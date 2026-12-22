//! FrankenPHP Dot-header Trust Spoof in PHP Guard.
//!
//! CVE-2026-128023 (dot-header spoof deny, lab fixture delivery shape).
//!
//! refuse dot-form spoofed trust headers on the profile route.
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}
fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() { return None; }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        let mut same = true;
        while j < needle.len() {
            if haystack[i + j].to_ascii_lowercase() != needle[j].to_ascii_lowercase() {
                same = false;
                break;
            }
            j += 1;
        }
        if same { return Some(i); }
        i += 1;
    }
    None
}
fn header_value<'a>(hdrs: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0usize;
    while i < hdrs.len() {
        let start = i;
        while i < hdrs.len() && hdrs[i] != b':' && hdrs[i] != b'\r' { i += 1; }
        let found = &hdrs[start..i.min(hdrs.len())];
        if eq_ignore_case(found, name) {
            if i < hdrs.len() && hdrs[i] == b':' { i += 1; }
            while i < hdrs.len() && (hdrs[i] == b' ' || hdrs[i] == b'\t') { i += 1; }
            let vstart = i;
            while i < hdrs.len() && hdrs[i] != b'\r' { i += 1; }
            return Some(&hdrs[vstart..i.min(hdrs.len())]);
        }
        while i + 1 < hdrs.len() && !(hdrs[i] == b'\r' && hdrs[i + 1] == b'\n') { i += 1; }
        i += 2;
    }
    None
}

struct FrankenphpDotHeaderTrustSpoofInPhpGuard;

impl RemediationModule<Request<'_>> for FrankenphpDotHeaderTrustSpoofInPhpGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() { return Ok(Decision::NeedMore); }
        let head = message.prefix();
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let method_end = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let method = &request_line[..method_end];
        let target = &request_line[(method_end + 1).min(request_line.len())..];
        let hdrs = &head[(line_end + 2).min(head.len())..];
        let body_range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let body = match message.bytes(body_range)? {
            Availability::Ready(bytes) => bytes,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let _ = body;
        const ROUTE: &[u8] = b"/api/profile";
        static DOTS: [&[u8]; 2] = [b"x.authenticated.user", b"x.forwarded.for"];
        if !target.has_prefix(ROUTE) { return Ok(Decision::Continue); }
        let mut hit = false;
        let mut i = 0usize;
        while i < hdrs.len() {
            let start = i;
            while i < hdrs.len() && hdrs[i] != b':' && hdrs[i] != b'\r' { i += 1; }
            let name = &hdrs[start..i.min(hdrs.len())];
            if DOTS.iter().any(|d| eq_ignore_case(name, d)) { hit = true; break; }
            while i + 1 < hdrs.len() && !(hdrs[i] == b'\r' && hdrs[i + 1] == b'\n') { i += 1; }
            i += 2;
        }
        if hit { return Ok(Decision::Refuse); }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    FrankenphpDotHeaderTrustSpoofInPhpGuard.evaluate(request, edits)
}

/// Compare only borrowed bytes. The native ABI does not supply libc comparison symbols.
trait LocalByteComparison {
    fn equal_bytes(&self, other: &[u8]) -> bool;
    fn has_prefix(&self, prefix: &[u8]) -> bool;
    fn has_suffix(&self, suffix: &[u8]) -> bool;
}

impl LocalByteComparison for [u8] {
    fn equal_bytes(&self, other: &[u8]) -> bool {
        // Follow the existing byte-prefix port to keep comparisons inside the module.
        self.len() == other.len()
            && self.iter().zip(other).all(|(x, y)| core::hint::black_box(*x) == *y)
    }

    fn has_prefix(&self, prefix: &[u8]) -> bool {
        self.get(..prefix.len()).is_some_and(|head| head.equal_bytes(prefix))
    }

    fn has_suffix(&self, suffix: &[u8]) -> bool {
        self.len().checked_sub(suffix.len()).is_some_and(|i| self[i..].equal_bytes(suffix))
    }
}

#[cfg(test)]
mod byte_comparison_tests {
    use super::LocalByteComparison;

    #[test]
    fn matches_standard_slice_operations() {
        let values: &[&[u8]] = &[b"", b"a", b"A", b"aa", b"ab", b"ba", b"abc", b"\0\xff", b"\xff"];
        for &left in values {
            for &right in values {
                assert_eq!(left.equal_bytes(right), left == right);
                assert_eq!(left.has_prefix(right), left.starts_with(right));
                assert_eq!(left.has_suffix(right), left.ends_with(right));
            }
        }
    }
}
