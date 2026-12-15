//! PyJWT Deeply Nested Token Header Guard for CVE-2026-102265 (native HTTP
//! Proof V1 authored view, refusal-only).
//!
//! PyJWT 2.13.0's `PyJWS._load()` base64url-decoded the compact JWS header
//! segment and passed it to `json.loads()` before signature verification.
//! CPython's JSON decoder raises `RecursionError` once nesting crosses the
//! native stack guard, and `_load()` caught only `ValueError`, so an
//! unauthenticated token with a deeply nested header escaped the documented
//! `PyJWTError` hierarchy and turned the request into an HTTP 500 with a full
//! traceback. The fix catches `RecursionError` and raises `DecodeError`.
//!
//! This callback scans the request target, every header value and the complete
//! request body for a compact-JWS-shaped base64url header segment that decodes
//! to JSON nested deeper than a conservative JOSE limit (64 levels; ordinary
//! JOSE headers use one or two). A matching token refuses. Tokens arriving as
//! ordinary ASCII base64url text are covered; the module holds no state and
//! performs no edits.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// No state persists between invocations.
pub const STATE_BYTES: u32 = 0;
/// The callback can continue, refuse, or await more original input.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The callback uses only the standard message and header-readiness views.
pub const REQUIRED_INPUTS: u64 = 0;

/// Maximum JSON container nesting accepted in a JOSE header.
const MAX_NESTING_DEPTH: usize = 64;
/// Base64url length needed to encode the nested bytes of that depth.
const MIN_CANDIDATE_RUN: usize = 86;

/// True for one unpadded URL-safe base64 alphabet byte.
fn is_b64url(byte: u8) -> bool {
    (byte >= b'A' && byte <= b'Z')
        || (byte >= b'a' && byte <= b'z')
        || (byte >= b'0' && byte <= b'9')
        || byte == b'-'
        || byte == b'_'
}

/// Six-bit value of one base64url alphabet byte.
fn b64url_value(byte: u8) -> u8 {
    if byte >= b'A' && byte <= b'Z' {
        byte - b'A'
    } else if byte >= b'a' && byte <= b'z' {
        byte - b'a' + 26
    } else if byte >= b'0' && byte <= b'9' {
        byte - b'0' + 52
    } else if byte == b'-' {
        62
    } else {
        63
    }
}

/// Decode one base64url run without allocation and report whether its first
/// JSON value nests deeper than `MAX_NESTING_DEPTH`.
fn run_nests_deeply(run: &[u8]) -> bool {
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut first_checked = false;
    let mut index = 0usize;
    while index < run.len() {
        accumulator = (accumulator << 6) | b64url_value(run[index]) as u32;
        bits += 6;
        index += 1;
        while bits >= 8 {
            bits -= 8;
            let byte = ((accumulator >> bits) & 0xFF) as u8;
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            if !first_checked {
                if byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' {
                    continue;
                }
                if byte != b'{' && byte != b'[' {
                    return false;
                }
                first_checked = true;
            }
            match byte {
                b'"' => in_string = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > MAX_NESTING_DEPTH as i32 {
                        return true;
                    }
                }
                b']' | b'}' => {
                    if depth > 0 {
                        depth -= 1;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// Scan `bytes` for a compact-JWS header segment followed by a payload dot.
fn contains_deep_token(bytes: &[u8]) -> bool {
    let length = bytes.len();
    let mut index = 0usize;
    while index < length {
        if !is_b64url(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < length && is_b64url(bytes[index]) {
            index += 1;
        }
        let run_length = index - start;
        if run_length >= MIN_CANDIDATE_RUN
            && index + 1 < length
            && bytes[index] == b'.'
            && is_b64url(bytes[index + 1])
            && run_nests_deeply(&bytes[start..index])
        {
            return true;
        }
    }
    false
}

/// Refuse a request carrying a deeply nested compact token in the target, a
/// header value or the complete body.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    match request.target()? {
        Availability::Ready(target) => {
            if contains_deep_token(target) {
                return Ok(Decision::Refuse);
            }
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    let mut index = 0u32;
    while index < count {
        match request.header(index)? {
            Availability::Ready(Some((_name, value))) => {
                if contains_deep_token(value) {
                    return Ok(Decision::Refuse);
                }
            }
            Availability::Ready(None) => break,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        }
        index += 1;
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    match request.message().bytes(range)? {
        Availability::Ready(body) => {
            if contains_deep_token(body) {
                return Ok(Decision::Refuse);
            }
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    Ok(Decision::Continue)
}
