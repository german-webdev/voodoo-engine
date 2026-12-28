use crate::{Error, Result, validate_name};
use percent_encoding::percent_decode_str;
use ve_http::Hints;

fn decode(s: &str) -> Option<String> {
    // Invalid escapes leave a literal percent, which validate_name rejects.
    let v = percent_decode_str(s).decode_utf8().ok()?;
    validate_name(&v).ok()?;
    Some(v.into_owned())
}

fn disposition(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?;
    let mut parts = s.split(';');
    let kind = parts.next()?.trim();
    if !kind.eq_ignore_ascii_case("attachment") && !kind.eq_ignore_ascii_case("inline") {
        return None;
    }
    let mut plain = None;
    let mut ext = None;
    let mut seen = std::collections::HashSet::new();
    for p in parts {
        let (key, value) = p.trim().split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return None;
        }
        let value = value.trim();
        match key.as_str() {
            "filename*" => {
                let mut fields = value.splitn(3, '\'');
                if fields.next()?.eq_ignore_ascii_case("utf-8") {
                    let lang = fields.next()?;
                    if !lang.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                        return None;
                    }
                    ext = decode(fields.next()?);
                }
            }
            "filename" => {
                let name = if let Some(v) = value.strip_prefix('"') {
                    v.strip_suffix('"')?
                } else if value.contains(char::is_whitespace) {
                    return None;
                } else {
                    value
                };
                if validate_name(name).is_ok() {
                    plain = Some(name.to_string())
                }
            }
            _ => {}
        }
    }
    ext.or(plain)
}

fn suffix(s: &str) -> &str {
    for ext in [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"] {
        if s.len() > ext.len() && s.to_ascii_lowercase().ends_with(ext) {
            return &s[s.len() - ext.len()..];
        }
    }
    s.rfind('.')
        .filter(|i| *i != 0)
        .map(|p| &s[p..])
        .unwrap_or("")
}

pub(super) fn choose(hints: Hints, stem: Option<&str>, private: bool) -> Result<String> {
    let name = if private {
        None
    } else {
        hints
            .disposition
            .as_deref()
            .and_then(disposition)
            .or_else(|| decode(&hints.component))
    }
    .unwrap_or_else(|| "download".to_owned());
    let ext = suffix(&name);
    let name = if let Some(stem) = stem {
        validate_name(stem)?;
        let own = suffix(stem);
        if own.is_empty() {
            format!("{stem}{ext}")
        } else if ext.is_empty() || own.eq_ignore_ascii_case(ext) {
            stem.to_owned()
        } else {
            return Err(Error::Denied);
        }
    } else {
        name
    };
    validate_name(&name)?;
    if matches!(
        suffix(&name).to_ascii_lowercase().as_str(),
        ".exe"
            | ".pif"
            | ".cpl"
            | ".wsf"
            | ".wsh"
            | ".msc"
            | ".msix"
            | ".msixbundle"
            | ".vbe"
            | ".jse"
            | ".sct"
            | ".scf"
            | ".appinstaller"
            | ".application"
            | ".msp"
            | ".mst"
            | ".psm1"
            | ".gadget"
            | ".chm"
            | ".com"
            | ".bat"
            | ".cmd"
            | ".msi"
            | ".sh"
            | ".ps1"
            | ".lnk"
            | ".url"
            | ".desktop"
            | ".scr"
            | ".vbs"
            | ".js"
            | ".jar"
            | ".reg"
            | ".hta"
    ) || name.starts_with('.')
    {
        return Err(Error::Denied);
    }
    Ok(name)
}

#[test]
fn fs02_http_names() {
    let choose_name = |cd: &str, stem: Option<&str>| {
        choose(
            Hints {
                component: "url%20file.bin".into(),
                disposition: Some(cd.as_bytes().to_vec()),
            },
            stem,
            false,
        )
    };
    assert_eq!(
        choose_name(
            "attachment; filename=a; filename*=UTF-8''%D0%B0.tar.xz",
            None
        )
        .unwrap(),
        "а.tar.xz"
    );
    assert_eq!(
        choose_name("attachment; filename=\"a.tar.xz\"", Some("архив")).unwrap(),
        "архив.tar.xz"
    );
    for invalid in [
        "attachment; filename=../a",
        "attachment; filename=a; FILENAME=b",
        "attachment; filename*=UTF-8''a%2fb",
        "attachment; filename=\"oops",
    ] {
        assert_eq!(choose_name(invalid, None).unwrap(), "url file.bin");
    }
    assert!(choose_name("attachment; filename=file.cmd", None).is_err());
    assert!(choose_name("attachment; filename=invoice.txt", Some("save.exe")).is_err());
}
