//! Single-stream transfers with bounded continuations. The sink is staging only.
use super::*;

pub const MAX_BODY: u64 = 8 * 1024 * 1024 * 1024;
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
        .filter(|s| {
            s.len() >= 2
                && s.len() <= 8192
                && s.starts_with('"')
                && s.ends_with('"')
                && s.as_bytes()[1..s.len() - 1]
                    .iter()
                    .all(|&b| b == 33 || (35..=126).contains(&b))
        })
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
                return Err(Error::Protocol);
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

impl Client {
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
        let mut url = policy::parse(input, None)?;
        let mut offset = 0;
        let mut ranged = true;
        let mut key: Option<(Url, u64, String)> = None;
        let mut hints = None;
        for _ in 0..16 {
            let req = Request {
                range: ranged.then_some(offset),
                if_range: key.as_ref().map(|k| k.2.as_str()),
                #[cfg(test)]
                authorization: None,
            };
            let mut r = self.get_until(url.as_str(), req, stop)?;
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
            let (len, more) = match r.status {
                200 if offset == 0
                    && range.is_none()
                    && (te.is_some() || cl.is_some() || expected_digest) =>
                {
                    (cl, false)
                }
                206 if ranged && r.url == url && (cl.is_some() || te.is_some()) => {
                    let (end, total) = content_range(range.ok_or(Error::Protocol)?, offset)?;
                    if total > MAX_BODY {
                        return Err(Error::Limit);
                    }
                    if cl.is_some_and(|v| v != end - offset) {
                        return Err(Error::Protocol);
                    }
                    let strong = tag(&r)?;
                    if let Some((uri, n, etag)) = &key {
                        if &r.url != uri || total != *n || strong.as_ref() != Some(etag) {
                            return Err(Error::Changed);
                        }
                    } else if end < total {
                        let Some(etag) = strong else {
                            ranged = false;
                            continue;
                        };
                        key = Some((r.url.clone(), total, etag));
                    }
                    (Some(end - offset), end < total)
                }
                _ if offset != 0 => return Err(Error::Changed),
                _ => return Err(Error::Protocol),
            };
            let _ = hints.get_or_insert_with(|| Hints {
                component: url.path().rsplit('/').next().unwrap_or("").to_string(),
                disposition: if r.url == url {
                    r.header("content-disposition")
                        .ok()
                        .flatten()
                        .map(Vec::from)
                } else {
                    None
                },
            });
            url = r.url.clone();
            let chunked = te.is_some();
            offset += copy_body(&mut r.body, chunked, len, &mut |block| {
                if stop() {
                    return Err(Error::Canceled);
                }
                sink(block)
            })?;
            if !more {
                return hints.ok_or(Error::Protocol);
            }
        }
        Err(Error::Limit)
    }
}
