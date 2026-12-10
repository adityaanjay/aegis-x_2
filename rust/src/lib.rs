//! AEGIS-X Rust accelerator.
//!
//! Every function here is an exact-parity port of its Python counterpart in
//! the aegis package. The Python core calls these when the module is importable
//! and falls back to the original Python implementation otherwise, so behavior
//! never changes — only speed.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use regex::Regex;
use std::sync::OnceLock;

#[allow(unused_imports)]
use pyo3::types::PyModule;

// ---------------------------------------------------------------------------
// cached regexes
// ---------------------------------------------------------------------------

fn ri(pattern: &str) -> Regex {
    static CACHE: OnceLock<std::sync::Mutex<Vec<(String, Regex)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let mut guard = cache.lock().unwrap();
    if let Some((_, re)) = guard.iter().find(|(p, _)| p == pattern) {
        return re.clone();
    }
    let re = Regex::new(&format!("(?i){pattern}"))
        .unwrap_or_else(|e| panic!("aegis_rust invalid regex '{pattern}': {e}"));
    guard.push((pattern.to_string(), re.clone()));
    re
}

// ---------------------------------------------------------------------------
// db_errors / stack_traces  (mirror: aegis/validation/engine.py)
// ---------------------------------------------------------------------------

const DB_SIGNATURES: &[(&str, &[&str])] = &[
    (
        "MySQL",
        &[
            r"you have an error in your sql syntax",
            r"warning: mysql",
            r"unclosed quotation mark",
            r"mysqli?_?[a-z_]*\(",
        ],
    ),
    (
        "PostgreSQL",
        &[
            r"pg_query\(\)",
            r"postgresql",
            r"unterminated quoted string",
            r"pg_[a-z_]+\(",
        ],
    ),
    (
        "MSSQL",
        &[
            r"microsoft sql server",
            r"odbc sql server driver",
            r"unclosed quotation mark before",
        ],
    ),
    ("Oracle", &[r"ora-\d{5}", r"oracle error"]),
    (
        "SQLite",
        &[r"sqlite3?\b.*error", r"unrecognized token", r"sqlite_master"],
    ),
    (
        "Generic",
        &[r"sql syntax", r"sql error", r"invalid query", r"database error"],
    ),
];

const STACK_SIGNATURES: &[&str] = &[
    r"traceback \(most recent call last\)",
    r#"file \"[^\"]+\.py\", line \d+"#,
    r"at [a-z0-9_$.]+\([A-Za-z0-9_.]+\.java:\d+\)",
    r"fatal error: ",
    r"uncaught (?:exception|error)",
    r"system\.\w+exception",
    r"warning: [a-z_]+\(\): supplied argument",
    r"notice: undefined (?:index|variable|offset)",
];

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// regex-crate `\b` equivalent check for a byte position in `bytes`.
fn word_boundary(bytes: &[u8], pos: usize) -> bool {
    let before = pos > 0 && is_word_byte(bytes[pos - 1]);
    let after = pos < bytes.len() && is_word_byte(bytes[pos]);
    before != after
}

fn compiled(pattern: &str) -> Regex {
    static CACHE: OnceLock<std::sync::Mutex<Vec<(String, Regex)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let mut guard = cache.lock().unwrap();
    if let Some((_, re)) = guard.iter().find(|(p, _)| p == pattern) {
        return re.clone();
    }
    let re = Regex::new(pattern)
        .unwrap_or_else(|e| panic!("aegis_rust invalid regex '{pattern}': {e}"));
    guard.push((pattern.to_string(), re.clone()));
    re
}

fn db_signature_regexes() -> &'static Vec<(&'static str, Vec<Regex>)> {
    static SIGS: OnceLock<Vec<(&'static str, Vec<Regex>)>> = OnceLock::new();
    SIGS.get_or_init(|| {
        DB_SIGNATURES
            .iter()
            .map(|(dbms, patterns)| (*dbms, patterns.iter().map(|p| compiled(p)).collect()))
            .collect()
    })
}

fn stack_signature_regexes() -> &'static Vec<Regex> {
    static SIGS: OnceLock<Vec<Regex>> = OnceLock::new();
    SIGS.get_or_init(|| STACK_SIGNATURES.iter().map(|p| compiled(p)).collect())
}

/// `\b`-aware contains for signatures with word boundaries handled manually.
#[pyfunction]
fn db_errors(py: Python<'_>, body: &str) -> PyResult<Vec<String>> {
    let _ = py;
    let lowered = body.to_lowercase();
    let mut found = Vec::new();
    for (dbms, regexes) in db_signature_regexes() {
        if regexes.iter().any(|re| re.is_match(&lowered)) {
            found.push(dbms.to_string());
        }
    }
    Ok(found)
}

#[pyfunction]
fn stack_traces(py: Python<'_>, body: &str) -> PyResult<Vec<String>> {
    let _ = py;
    let lowered = body.to_lowercase();
    Ok(stack_signature_regexes()
        .iter()
        .filter(|re| re.is_match(&lowered))
        .map(|re| re.as_str().to_string())
        .collect())
}

// ---------------------------------------------------------------------------
// reflection_context  (mirror: aegis/validation/engine.py)
// ---------------------------------------------------------------------------

#[pyfunction]
fn reflection_context(py: Python<'_>, body: &str, marker: &str) -> PyResult<String> {
    let _ = py;
    let idx = match body.find(marker) {
        Some(i) => i,
        None => return Ok(String::new()),
    };
    let start = idx.saturating_sub(80);
    let before = &body[start..idx];
    let after = &body[(idx + marker.len())..(idx + marker.len() + 80).min(body.len())];

    if ri(r"<script[\s>]").is_match(before) || ri(r"</script>").is_match(after) {
        return Ok("javascript-context".to_string());
    }
    if ri(r"<[a-zA-Z][^>]*$").is_match(before) && ri(r"[^>]*/?>").is_match(after) {
        if ri(r#"['"]\s*$"#).is_match(before) {
            return Ok("attribute-context".to_string());
        }
        return Ok("tag-context".to_string());
    }
    let after_first_segment = after.split('>').next().unwrap_or("");
    if ri(r"<[a-zA-Z][^>]*>").is_match(before) && !after_first_segment.contains('<') {
        return Ok("html-body-context".to_string());
    }
    if ri(r"(?:^|>)\s*[^<>]*$").is_match(before) {
        return Ok("html-body-context".to_string());
    }
    Ok("unknown-context".to_string())
}

// ---------------------------------------------------------------------------
// inject_query_param  (mirror: aegis/validation/engine.py + aegis/poc/payloads.py)
// ---------------------------------------------------------------------------

fn percent_decode_plus(input: &str) -> String {
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len());
    let src = input.as_bytes();
    let mut i = 0;
    while i < src.len() {
        match src[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' => {
                let hex_ok = i + 2 < src.len() && src[i + 1].is_ascii_hexdigit() && src[i + 2].is_ascii_hexdigit();
                if hex_ok {
                    let hi = (src[i + 1] as char).to_digit(16).unwrap() as u8;
                    let lo = (src[i + 2] as char).to_digit(16).unwrap() as u8;
                    bytes.push(hi * 16 + lo);
                    i += 3;
                } else {
                    bytes.push(b'%');
                    i += 1;
                }
            }
            b => {
                bytes.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn percent_encode_plus(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn parse_qsl_keep_blank(query: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for field in query.split('&') {
        if field.is_empty() {
            continue;
        }
        match field.find('=') {
            Some(pos) => pairs.push((percent_decode_plus(&field[..pos]), percent_decode_plus(&field[pos + 1..]))),
            None => pairs.push((percent_decode_plus(field), String::new())),
        }
    }
    pairs
}

fn urlencode_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode_plus(k), percent_encode_plus(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[pyfunction]
fn inject_query_param(py: Python<'_>, url: &str, name: &str, value: &str) -> PyResult<String> {
    let _ = py;
    let (base, query, fragment) = match url.find('#') {
        Some(h) => {
            let (before, frag) = url.split_at(h);
            let frag = &frag[1..];
            match before.find('?') {
                Some(q) => (before[..q].to_string(), Some(before[q + 1..].to_string()), Some(frag.to_string())),
                None => (before.to_string(), None, Some(frag.to_string())),
            }
        }
        None => match url.find('?') {
            Some(q) => (url[..q].to_string(), Some(url[q + 1..].to_string()), None),
            None => (url.to_string(), None, None),
        },
    };
    let existing = query.map(|q| parse_qsl_keep_blank(&q)).unwrap_or_default();
    let mut new_pairs: Vec<(String, String)> = Vec::with_capacity(existing.len() + 1);
    let mut replaced = false;
    for (k, v) in existing {
        if k == name {
            new_pairs.push((k, value.to_string()));
            replaced = true;
        } else {
            new_pairs.push((k, v));
        }
    }
    if !replaced {
        new_pairs.push((name.to_string(), value.to_string()));
    }
    let mut out = base;
    out.push('?');
    out.push_str(&urlencode_pairs(&new_pairs));
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(&frag);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// JWT helpers  (mirror: aegis/detectors/advanced/advanced.py)
// ---------------------------------------------------------------------------

fn b64url_decode(segment: &str) -> Option<Vec<u8>> {
    const INVALID: u8 = 0xFF;
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => INVALID,
        }
    }
    let filtered: Vec<u8> = segment
        .bytes()
        .filter(|&b| b != b'=' && b != b'\n' && b != b'\r')
        .collect();
    let mut out = Vec::with_capacity(filtered.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in &filtered {
        let v = val(b);
        if v == INVALID {
            return None;
        }
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

#[pyfunction]
fn find_jwts(py: Python<'_>, body: &str) -> PyResult<Vec<String>> {
    let _ = py;
    let re = ri(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*");
    Ok(re.find_iter(body).map(|m| m.as_str().to_string()).collect())
}

/// Returns (alg, empty_signature) when the token's header decodes and declares
/// an `alg`, mirroring JWTWeaknessDetector's local decode.
#[pyfunction]
fn jwt_weakness(py: Python<'_>, token: &str) -> PyResult<Option<(String, bool)>> {
    let _ = py;
    let token = token.trim_end_matches('.');
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() < 2 {
        return Ok(None);
    }
    let header_bytes = match b64url_decode(segments[0]) {
        Some(b) => b,
        None => return Ok(None),
    };
    let header: serde_json::Value = match serde_json::from_slice(&header_bytes) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let alg = match header.get("alg").and_then(|a| a.as_str()) {
        Some(a) => a.to_string(),
        None => return Ok(None),
    };
    let empty_sig = segments.len() < 3 || segments[2].is_empty();
    Ok(Some((alg, empty_sig)))
}

// ---------------------------------------------------------------------------
// form / subresource extraction  (mirror: aegis/detectors/advanced/advanced.py)
// ---------------------------------------------------------------------------

#[pyfunction]
fn extract_forms(py: Python<'_>, body: &str) -> PyResult<Vec<(String, String)>> {
    let _ = py;
    let re = ri(r"(<form\b[^>]*>)(.*?)</form>");
    Ok(re
        .captures_iter(body)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect())
}

#[pyfunction]
fn extract_subresources(py: Python<'_>, body: &str) -> PyResult<Vec<String>> {
    let _ = py;
    let re = ri(r#"<(?:script|img|iframe|source|video|audio|link)\b[^>]+(?:src|href)=['"]http://[^'"]+"#);
    Ok(re.find_iter(body).map(|m| m.as_str().to_string()).collect())
}

// ---------------------------------------------------------------------------
// module
// ---------------------------------------------------------------------------

#[pymodule]
fn aegis_rust(_py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(db_errors, m)?)?;
    m.add_function(wrap_pyfunction!(stack_traces, m)?)?;
    m.add_function(wrap_pyfunction!(reflection_context, m)?)?;
    m.add_function(wrap_pyfunction!(inject_query_param, m)?)?;
    m.add_function(wrap_pyfunction!(find_jwts, m)?)?;
    m.add_function(wrap_pyfunction!(jwt_weakness, m)?)?;
    m.add_function(wrap_pyfunction!(extract_forms, m)?)?;
    m.add_function(wrap_pyfunction!(extract_subresources, m)?)?;
    Ok(())
}
