//! Java4Shell Base64 Tail Guard.
//!
//! CVE-2026-114938 (padded_tail rule, lab fixture delivery shape).
//!
//! Refuses the malformed Base64 padded-tail shapes that drive the x86-64
//! decoder intrinsic's store-mask underflow (Java4Shell): Base64 values of
//! length >= 64 whose final 64-aligned chunk is 1..3 bytes of padding tail
//! (`len % 64` in 1..=3 with a trailing `=`). The 65-byte (`A` * 64 + `=`)
//! and 129-byte (`A` * 128 + `=`) documented triggers are covered. Every
//! refused value is invalid Base64 that can never decode, so benign traffic
//! (whose values are always a multiple of 4 long) is unaffected.
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/api/decode";

fn is_b64_alphabet(b: u8) -> bool {
    (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z') || (b >= b'0' && b <= b'9')
        || b == b'+' || b == b'/' || b == b'='
}

/// True when the bytes contain a maximal Base64-alphabet run whose length `L >= 64`
/// satisfies `L % 64` in 1..=3 and ends with `=`: the documented padded-tail
/// underflow family. Valid Base64 values are a multiple of 4 long, so their
/// remainder modulo 64 is never 1, 2, or 3 and they never match.
fn has_underflow_tail(bytes: &[u8]) -> bool {
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if !is_b64_alphabet(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && is_b64_alphabet(bytes[i]) {
            i += 1;
        }
        let len = i - start;
        if len >= 64 {
            let tail = len % 64;
            if (tail == 1 || tail == 2 || tail == 3) && bytes[i - 1] == b'=' {
                return true;
            }
        }
    }
    false
}

struct Java4ShellBase64TailGuard;

impl RemediationModule<Request<'_>> for Java4ShellBase64TailGuard {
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
        let path_at = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let target = &request_line[path_at + 1..];
        if !target.has_prefix(ROUTE) { return Ok(Decision::Continue); }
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
        // The trigger rides the request body (upload and message fields) or the
        // Authorization: Basic credentials in the head.
        if has_underflow_tail(body) { return Ok(Decision::Refuse); }
        if has_underflow_tail(head) { return Ok(Decision::Refuse); }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    Java4ShellBase64TailGuard.evaluate(request, edits)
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
