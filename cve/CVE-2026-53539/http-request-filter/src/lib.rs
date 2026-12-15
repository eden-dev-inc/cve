//! Python-Multipart Semicolon Querystring Guard for CVE-2026-53539 (native
//! HTTP Proof V1 authored view, refusal-only).
//!
//! python-multipart before 0.0.30 parsed `application/x-www-form-urlencoded`
//! bodies with a two-step separator lookup: `data.find(b"&", i)` over the
//! remaining buffer, and only when that failed `data.find(b";", i)`. A body
//! using `;` separators with no `&` ahead made every field iteration rescan
//! the remaining buffer, giving O(B^2) byte comparisons per chunk and a CPU
//! denial of service. The fix treats only `&` as a field separator.
//!
//! This callback refuses a complete `application/x-www-form-urlencoded`
//! request whose body, after its last `&`, still carries a large
//! semicolon-heavy suffix: at least 16 semicolons in a suffix of at least 256
//! bytes, or a suffix whose semicolon count times byte length reaches the work
//! budget. Bodies using `&` separators, and ordinary short values that happen
//! to contain semicolons, continue unchanged. The module holds no state and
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

/// Minimum semicolon count in the suffix for the advisory's field-scan shape.
const MIN_SEMICOLONS: usize = 16;
/// Minimum suffix byte length paired with `MIN_SEMICOLONS`.
const MIN_SUFFIX_BYTES: usize = 256;
/// Work budget for the rough suffix scan product (fields times bytes).
const WORK_BUDGET: u64 = 2_000_000;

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

/// True when a Content-Type value names `application/x-www-form-urlencoded`.
fn is_form_urlencoded(value: &[u8]) -> bool {
    let mut boundary = 0;
    while boundary < value.len() && value[boundary] != b';' {
        boundary += 1;
    }
    let mut start = 0;
    let mut end = boundary;
    while start < end && (value[start] == b' ' || value[start] == b'\t') {
        start += 1;
    }
    while end > start && (value[end - 1] == b' ' || value[end - 1] == b'\t') {
        end -= 1;
    }
    let media = b"application/x-www-form-urlencoded";
    if end - start != media.len() {
        return false;
    }
    let mut index = 0;
    while index < media.len() {
        if lower(value[start + index]) != media[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// True when the body's post-last-`&` suffix can force quadratic parsing.
fn suffix_is_expensive(body: &[u8]) -> bool {
    let mut last_ampersand: Option<usize> = None;
    let mut index = 0usize;
    while index < body.len() {
        if body[index] == b'&' {
            last_ampersand = Some(index);
        }
        index += 1;
    }
    let start = match last_ampersand {
        Some(position) => position + 1,
        None => 0,
    };
    let suffix = &body[start..];
    if suffix.len() < MIN_SEMICOLONS {
        return false;
    }
    let mut semicolons = 0usize;
    let mut scan = 0usize;
    while scan < suffix.len() {
        if suffix[scan] == b';' {
            semicolons += 1;
        }
        scan += 1;
    }
    if semicolons == 0 {
        return false;
    }
    if semicolons >= MIN_SEMICOLONS && suffix.len() >= MIN_SUFFIX_BYTES {
        return true;
    }
    semicolons >= 2
        && (semicolons as u64 + 1).saturating_mul(suffix.len() as u64) >= WORK_BUDGET
}

/// Refuse a crafted semicolon-separated form body before the origin parser runs.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut form = false;
    let mut index = 0u32;
    while index < count {
        match request.header(index)? {
            Availability::Ready(Some((name, value))) => {
                if header_name_is(name, b"content-type") && is_form_urlencoded(value) {
                    form = true;
                }
            }
            Availability::Ready(None) => break,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        }
        index += 1;
    }
    if !form {
        return Ok(Decision::Continue);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    match request.message().bytes(range)? {
        Availability::Ready(body) => {
            if suffix_is_expensive(body) {
                return Ok(Decision::Refuse);
            }
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    Ok(Decision::Continue)
}
