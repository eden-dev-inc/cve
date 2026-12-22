//! GPUStack Source IP Header Guard.
//!
//! refuse the spoofed-loopback X-Forwarded-For trust
//! primitive (CVE-2026-102895 shape).
//!
//! CVE-2026-102895: GPUStack (force_auth_localhost=false, the pre-2.2.0
//! default) treats a request whose source IP is loopback as the built-in
//! administrator. In the vendor's embedded-gateway mode (gpustack/api/auth.py,
//! client_ip_getter), the source IP is the X-GPUStack-Real-IP header — the
//! forged-header path in the advisory. This module refuses API-surface
//! requests whose X-GPUStack-Real-IP header value equals the loopback
//! address — the exact vendor trust claim. Requests presenting any other
//! source IP, and requests without the header, pass unchanged. Other
//! headers (e.g. X-Forwarded-For) are not the trust source and are ignored.
//! no_std.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// API surface in scope.
const ROUTE: &[u8] = b"/api/v1/";

/// The header this module inspects (case-insensitive match on the name).
const HEADER: &[u8] = b"x-gpustack-real-ip:";

/// The loopback value the vendor compares against.
const LOOPBACK: &[u8] = b"127.0.0.1";

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if eq_ignore_case(&haystack[i..i + needle.len()], needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

struct GpustackSourceIpHeaderGuard;

impl RemediationModule<Request<'_>> for GpustackSourceIpHeaderGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let head = message.prefix();
        // request line scope: <METHOD> /api/v1/...
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let path_at = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let path = &request_line[path_at + 1..];
        if !path.has_prefix(ROUTE) {
            return Ok(Decision::Continue);
        }
        // header value: bytes after the name until CRLF, skipping spaces
        let Some(at) = find_ignore_case(head, HEADER) else {
            return Ok(Decision::Continue);
        };
        let mut v = at + HEADER.len();
        while v < head.len() && is_space(head[v]) {
            v += 1;
        }
        // The value ends at the header line's CRLF; the vendor compares the
        // trimmed value for equality with the loopback address.
        let mut end = v;
        while end + 1 < head.len() && !(head[end] == b'\r' && head[end + 1] == b'\n') {
            end += 1;
        }
        let value = &head[v..end];
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if value.equal_bytes(LOOPBACK) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    GpustackSourceIpHeaderGuard.evaluate(request, edits)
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
