//! Single-stream transfers with bounded continuations. The sink is staging only.
use super::*;

pub const MAX_BODY: u64 = 8 * 1024 * 1024 * 1024;
#[derive(Clone)]
pub struct Hints {
    pub disposition: Option<Vec<u8>>,
    pub component: String,
}

fn number(s: &str) -> Result<u64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Protocol);
    }
    s.parse().map_err(|_| Error::Protocol)
}

fn field<'a>(r: &'a Response<'_>, k: &str) -> Result<Option<&'a str>> {
    r.header(k)?
        .map(|b| std::str::from_utf8(b).map_err(|_| Error::Protocol))
        .transpose()
}

fn content_range(s: &str, start: u64) -> Result<(u64, u64)> {
    let (unit, s) = s.split_once(' ').ok_or(Error::Protocol)?;
    let (pair, total) = s.split_once('/').ok_or(Error::Protocol)?;
    let (from, to) = pair.split_once('-').ok_or(Error::Protocol)?;
    let end = number(to)?;
    let total = number(total)?;
    if !unit.eq_ignore_ascii_case("bytes") || number(from)? != start || end < start || end >= total
    {
        return Err(Error::Protocol);
    }
    Ok((end + 1, total))
}

fn tag(r: &Response<'_>) -> Result<Option<String>> {
    // Conservatively disable joining for any varying representation.
    if r.header("vary")?.is_some() {
        return Ok(None);
    }
    Ok(field(r, "etag")?
        .filter(|s| strong_tag(s))
        .map(str::to_string))
}

fn line(input: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input
        .take(1025)
        .read_until(b'\n', &mut buf)
        .map_err(|e| transport_error(e, Error::Connection))?;
    if !buf.ends_with(b"\r\n") || buf.len() > 1024 {
        return Err(Error::Protocol);
    }
    buf.truncate(buf.len() - 2);
    Ok(buf)
}

fn copy_body(
    input: &mut BufReader<Stream>,
    chunked: bool,
    len: Option<u64>,
    sink: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let mut buf = [0; 65536];
    let mut total = 0u64;
    loop {
        let mut left = if chunked {
            let size = line(input)?;
            if size.is_empty() || size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
                return Err(Error::Protocol);
            }
            let size =
                u64::from_str_radix(std::str::from_utf8(&size).map_err(|_| Error::Protocol)?, 16)
                    .map_err(|_| Error::Protocol)?;
            if size == 0 {
                if !line(input)?.is_empty() {
                    return Err(Error::Protocol);
                }
                break;
            }
            if total
                .checked_add(size)
                .is_none_or(|n| n > MAX_BODY || len.is_some_and(|l| n > l))
            {
                return Err(Error::Protocol);
            }
            size
        } else {
            len.unwrap_or(u64::MAX)
        };
        while left != 0 {
            let limit = left.min(buf.len() as u64) as usize;
            let n = input
                .read(&mut buf[..limit])
                .map_err(|e| transport_error(e, Error::Connection))?;
            if n == 0 {
                if !chunked && len.is_none() {
                    return Ok(total);
                }
                return Err(Error::Truncated);
            }
            total = total.checked_add(n as u64).ok_or(Error::Protocol)?;
            if total > MAX_BODY {
                return Err(Error::Limit);
            }
            sink(&buf[..n])?;
            left -= n as u64;
        }
        if !chunked {
            break;
        }
        if !line(input)?.is_empty() {
            return Err(Error::Protocol);
        }
    }
    if len.is_some_and(|l| l != total) || !input.buffer().is_empty() {
        return Err(Error::Protocol);
    }
    Ok(total)
}

/// A half-open hole belonging to a previously selected representation.
#[derive(Clone, Copy)]
pub struct Span<'a> {
    pub start: u64,
    pub end: u64,
    pub total: u64,
    pub tag: &'a str,
}

pub struct Segment<'a> {
    response: Response<'a>,
    pub hints: Hints,
    pub validator: Option<String>,
    pub total: Option<u64>,
    pub end: Option<u64>,
    start: u64,
    chunked: bool,
}
impl Segment<'_> {
    pub fn partial(&self) -> bool {
        self.response.status == 206
    }
    /// Success confirms framing, including the final chunk and exact range length.
    pub fn copy(
        mut self,
        stop: &dyn Fn() -> bool,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<u64> {
        copy_body(
            &mut self.response.body,
            self.chunked,
            self.end.map(|n| n - self.start),
            &mut |bytes| {
                if stop() {
                    return Err(Error::Canceled);
                }
                sink(bytes)
            },
        )
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn after(raw: &str, now: u64) -> Option<u64> {
    if !raw.is_empty() && raw.bytes().all(|c| c.is_ascii_digit()) {
        return Some(
            now.saturating_add(raw.parse::<u64>().unwrap_or(u64::MAX).saturating_mul(1000)),
        );
    }
    use time::{OffsetDateTime, format_description::well_known::Rfc2822};
    let date = OffsetDateTime::parse(raw, &Rfc2822).ok()?;
    u64::try_from(date.unix_timestamp()).ok()?.checked_mul(1000)
}

impl Client {
    /// Validate the complete head before allowing staging. The admission callback
    /// runs before DNS for every hop, including same-origin redirects.
    pub fn segment(
        &mut self,
        input: &str,
        expected: bool,
        span: Option<Span<'_>>,
        stop: &dyn Fn() -> bool,
        mut admit: impl FnMut(&str) -> Result<()>,
    ) -> Result<Segment<'_>> {
        let url = parse(input, None)?;
        if span.is_some_and(|s| {
            s.start >= s.end || s.end > s.total || s.total > MAX_BODY || !strong_tag(s.tag)
        }) {
            return Err(Error::Protocol);
        }
        let start = span.map_or(0, |s| s.start);
        let mut ranged = true;
        let mut empty = false;
        loop {
            let req = Request {
                range: ranged.then_some(start),
                if_range: span.map(|s| s.tag),
                #[cfg(test)]
                authorization: None,
            };
            let r = self.get_bounded(input, req, span.map(|s| s.end), stop, &mut admit)?;
            if span.is_some() && r.url != url {
                return Err(Error::Changed);
            }
            match r.status {
                408 | 429 | 500 | 502 | 503 | 504 => {
                    return Err(Error::Temporary(
                        field(&r, "retry-after")
                            .ok()
                            .flatten()
                            .and_then(|v| after(v, now_ms())),
                    ));
                }
                401 | 403 | 404 | 410 => return Err(Error::Unavailable(r.status)),
                412 => return Err(Error::Changed),
                416 => {
                    let n = field(&r, "content-range")?
                        .and_then(|v| v.split_once(" */"))
                        .and_then(|(unit, n)| {
                            unit.eq_ignore_ascii_case("bytes")
                                .then(|| number(n).ok())
                                .flatten()
                        });
                    if span.is_none() && ranged && n == Some(0) {
                        empty = true;
                        ranged = false;
                        continue;
                    }
                    if let (Some(s), Some(n)) = (span, n)
                        && s.total != n
                    {
                        return Err(Error::Changed);
                    }
                    return Err(Error::Unsatisfied(n));
                }
                200 => {
                    if let Some(s) = span {
                        return Err(if tag(&r)?.as_deref() == Some(s.tag) {
                            Error::RangeIgnored
                        } else {
                            Error::Changed
                        });
                    }
                }
                _ => {}
            }
            let cl = field(&r, "content-length")?.map(number).transpose()?;
            if cl.is_some_and(|n| n > MAX_BODY) {
                return Err(Error::Limit);
            }
            let te = field(&r, "transfer-encoding")?;
            if te.is_some_and(|v| !v.eq_ignore_ascii_case("chunked") || cl.is_some())
                || field(&r, "content-encoding")?
                    .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
                || field(&r, "content-type")?
                    .is_some_and(|v| v.to_ascii_lowercase().starts_with("multipart/"))
            {
                return Err(Error::Protocol);
            }
            let range = field(&r, "content-range")?;
            // Redirected and varying responses can only be used as one complete body.
            let validator = if url == r.url { tag(&r)? } else { None };
            let (end, total) = match r.status {
                200 if range.is_none() && (te.is_some() || cl.is_some() || expected) => {
                    if empty {
                        if r.url != url
                            || cl.is_some_and(|v| v != 0)
                            || (te.is_none() && cl.is_none())
                        {
                            return Err(Error::Protocol);
                        }
                        (Some(0), Some(0))
                    } else {
                        (cl, cl)
                    }
                }
                206 if ranged && r.url == url && (cl.is_some() || te.is_some()) => {
                    let (end, total) = content_range(range.ok_or(Error::Protocol)?, start)?;
                    if total > MAX_BODY {
                        return Err(Error::Limit);
                    }
                    if cl.is_some_and(|v| v != end - start) || span.is_some_and(|s| end > s.end) {
                        return Err(Error::Protocol);
                    }
                    if let Some(s) = span {
                        if total != s.total || validator.as_deref() != Some(s.tag) {
                            return Err(Error::Changed);
                        }
                    } else if end < total && validator.is_none() {
                        ranged = false;
                        continue;
                    }
                    (Some(end), Some(total))
                }
                _ => return Err(Error::Protocol),
            };
            let hints = Hints {
                component: url.path().rsplit('/').next().unwrap_or("").to_string(),
                disposition: if r.url == url {
                    r.header("content-disposition")
                        .ok()
                        .flatten()
                        .map(Vec::from)
                } else {
                    None
                },
            };
            return Ok(Segment {
                hints,
                validator,
                total,
                end,
                start,
                chunked: te.is_some(),
                response: r,
            });
        }
    }

    /// Stream one representation into private staging. A caller supplying an expected
    /// digest must compare it with the complete staged object before publication.
    pub fn receive(
        &mut self,
        input: &str,
        expected_digest: bool,
        sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Hints> {
        self.receive_until(input, expected_digest, &|| false, sink)
    }
    pub fn receive_until(
        &mut self,
        input: &str,
        expected_digest: bool,
        stop: &dyn Fn() -> bool,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Hints> {
        let mut key = None::<(String, u64)>;
        let mut start = 0;
        let mut hints = None;
        for _ in 0..16 {
            let span = key.as_ref().map(|(tag, n)| Span {
                start,
                end: *n,
                total: *n,
                tag,
            });
            let segment = self.segment(input, expected_digest, span, stop, |_| Ok(()))?;
            hints.get_or_insert_with(|| segment.hints.clone());
            let total = segment.total;
            if let (Some(n), Some(tag)) = (total, &segment.validator) {
                key = Some((tag.clone(), n));
            }
            start += segment.copy(stop, &mut sink)?;
            if total.is_none_or(|n| n == start) {
                return hints.ok_or(Error::Protocol);
            }
        }
        Err(Error::Limit)
    }
}
fn strong_tag(s: &str) -> bool {
    s.len() >= 2
        && s.len() <= 8192
        && s.starts_with('"')
        && s.ends_with('"')
        && s.as_bytes()[1..s.len() - 1]
            .iter()
            .all(|&b| b == 33 || (35..=126).contains(&b))
}

#[test]
fn http06_retry_after() {
    assert_eq!(after("3", 100), Some(3100));
    assert_eq!(after("Thu, 01 Jan 1970 00:00:05 GMT", 0), Some(5000));
    assert_eq!(after("never", 100), None);
    assert_eq!(after("999999999999999999999", 0), Some(u64::MAX));
}
