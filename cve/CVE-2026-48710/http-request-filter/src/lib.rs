//! Starlette Host Header Validation Guard for CVE-2026-48710 (native HTTP
//! Proof V1 authored view, refusal-only).
//!
//! Starlette before 1.0.1 reconstructed `request.url` from the raw `Host`
//! request header and re-parsed `http://{host}{path}`. A `Host` value carrying
//! characters outside the RFC 3986 host grammar (`/`, `?`, `#`, `@`, ...)
//! moved the path/query/fragment boundaries so `request.url.path` no longer
//! matched the routed path, bypassing path-based middleware checks. The fixed
//! release validates `Host` against
//! `^([a-z0-9.-]+|\[[a-f0-9]*:[a-f0-9.:]+\])(?::[0-9]+)?$` case-insensitively
//! and falls back to `scope["server"]` for malformed values.
//!
//! This callback refuses a complete request whose `Host` header is malformed
//! by that grammar, or that carries more than one `Host` header. An ordinary
//! single `Host` header in the valid grammar continues unchanged. The module
//! holds no state, performs no edits and uses bounded header scans only.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// No state persists between invocations.
pub const STATE_BYTES: u32 = 0;
/// The callback can continue, refuse, or await more original input.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The callback uses only the standard message and header-readiness views.
pub const REQUIRED_INPUTS: u64 = 0;

/// Fold an ASCII letter to lowercase and leave every other byte unchanged.
fn lower(byte: u8) -> u8 {
    if byte >= b'A' && byte <= b'Z' {
        byte + 32
    } else {
        byte
    }
}

/// Compare a header name with a lowercase ASCII literal, ignoring case.
fn header_name_is(name: &[u8], expected: &[u8]) -> bool {
    if name.len() != expected.len() {
        return false;
    }
    let mut index = 0;
    while index < name.len() {
        if lower(name[index]) != expected[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// True for a hexadecimal digit accepted in the RFC 3986 IPv6 literal.
fn is_hex(byte: u8) -> bool {
    (byte >= b'0' && byte <= b'9')
        || (byte >= b'a' && byte <= b'f')
        || (byte >= b'A' && byte <= b'F')
}

/// True for a digit accepted in the optional port suffix.
fn is_digit(byte: u8) -> bool {
    byte >= b'0' && byte <= b'9'
}

/// True for an RFC 3986 reg-name byte accepted by the fixed Starlette check.
fn is_reg_byte(byte: u8) -> bool {
    (byte >= b'a' && byte <= b'z')
        || (byte >= b'A' && byte <= b'Z')
        || is_digit(byte)
        || byte == b'.'
        || byte == b'-'
}

/// Validate one `Host` header value against the fixed Starlette grammar:
/// `([a-z0-9.-]+|\[[a-f0-9]*:[a-f0-9.:]+\])(:[0-9]+)?` case-insensitively.
fn valid_host(value: &[u8]) -> bool {
    let length = value.len();
    if length == 0 {
        return false;
    }
    let mut index = 0usize;
    if value[0] == b'[' {
        // IP-literal: '[' hex* ':' transport-set+ ']'.
        index = 1;
        let inner_start = index;
        while index < length && value[index] != b']' {
            let byte = value[index];
            if !(is_hex(byte) || byte == b':' || byte == b'.') {
                return false;
            }
            index += 1;
        }
        if index >= length {
            return false;
        }
        // Require hex* then ':' then at least one byte after the first ':'.
        let mut colon = inner_start;
        while colon < index && value[colon] != b':' {
            if !is_hex(value[colon]) {
                return false;
            }
            colon += 1;
        }
        if colon >= index || colon + 1 >= index {
            return false;
        }
        index += 1;
    } else {
        let start = index;
        while index < length && is_reg_byte(value[index]) {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    if index == length {
        return true;
    }
    if value[index] != b':' {
        return false;
    }
    index += 1;
    let port_start = index;
    while index < length {
        if !is_digit(value[index]) {
            return false;
        }
        index += 1;
    }
    index > port_start
}

/// Refuse a malformed or duplicate Host header before the message is accepted.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut hosts = 0u32;
    let mut index = 0u32;
    while index < count {
        match request.header(index)? {
            Availability::Ready(Some((name, value))) => {
                if header_name_is(name, b"host") {
                    hosts += 1;
                    if hosts > 1 || !valid_host(value) {
                        return Ok(Decision::Refuse);
                    }
                }
            }
            Availability::Ready(None) => break,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        }
        index += 1;
    }
    Ok(Decision::Continue)
}
