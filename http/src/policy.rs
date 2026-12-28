use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use url::{Host, Url};

pub(crate) fn parse(text: &str, base: Option<&Url>) -> Result<Url> {
    if text.is_empty()
        || text.len() > 65536
        || text.contains('\\')
        || (base.is_none() && text.contains('#'))
        || text.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::InvalidUrl);
    }
    let mut url = Url::options()
        .base_url(base)
        .parse(text)
        .map_err(|_| Error::InvalidUrl)?;
    url.set_fragment(None);
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Unsupported);
    }
    if base.is_none()
        && !text
            .get(..url.scheme().len() + 3)
            .is_some_and(|s| s.eq_ignore_ascii_case(&format!("{}://", url.scheme())))
    {
        return Err(Error::InvalidUrl);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host().is_none()
        || url.port() == Some(0)
        || url.as_str().len() > 65536
    {
        return Err(Error::InvalidUrl);
    }
    if base.is_some_and(|b| b.scheme() == "https" && url.scheme() != "https") {
        return Err(Error::Downgrade);
    }
    Ok(url)
}

pub(crate) fn name(url: &Url) -> Result<String> {
    Ok(match url.host().ok_or(Error::InvalidUrl)? {
        Host::Domain(n) => n.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    })
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [168, 63, 129, 16]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..]
                        | [0x2002 | 0x3ffe, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Policy {
    Public,
    Loopback(u16),
}

pub(crate) fn resolve(name: &str, port: u16) -> Result<Vec<IpAddr>> {
    (name, port)
        .to_socket_addrs()
        .map_err(|_| Error::Dns)
        .map(|list| list.map(|a| a.ip()).take(65).collect())
}

impl Policy {
    pub(crate) fn approve(
        &self,
        url: &Url,
        resolver: impl FnOnce(&str, u16) -> Result<Vec<IpAddr>>,
    ) -> Result<SocketAddr> {
        let port = url.port_or_known_default().ok_or(Error::InvalidUrl)?;
        let host = url.host().ok_or(Error::InvalidUrl)?;
        if let Self::Loopback(expected) = self {
            if port != *expected || !matches!(host, Host::Ipv4(Ipv4Addr::LOCALHOST)) {
                return Err(Error::DeniedAddress);
            }
            return Ok(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port));
        }
        let addresses = match host {
            Host::Ipv4(v) => vec![v.into()],
            Host::Ipv6(v) => vec![v.into()],
            Host::Domain(n) => {
                let dns = n.strip_suffix('.').unwrap_or(n);
                if dns.len() > 253
                    || !dns.contains('.')
                    || dns == "home.arpa"
                    || !dns
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
                    || dns.ends_with(".local")
                    || dns.ends_with(".localhost")
                    || dns.ends_with(".internal")
                    || dns.ends_with(".home.arpa")
                    || dns.ends_with(".onion")
                    || dns.split('.').any(|s| s.is_empty() || s.len() > 63)
                {
                    return Err(Error::DeniedAddress);
                }
                // Root-qualified queries avoid applying a local search suffix.
                resolver(&format!("{dns}."), port)?
            }
        };
        if addresses.is_empty() || addresses.len() > 64 {
            return Err(Error::Dns);
        }
        if !addresses.iter().copied().all(public) {
            return Err(Error::DeniedAddress);
        }
        Ok(SocketAddr::new(addresses[0], port))
    }
}
