//! AhsayCBS Replication Receiver Command Guard.
//!
//! CVE-2026-105134 (cmd_needles rule, lab fixture delivery shape).
//!
//! refuse shell metacharacters in receiver form fields.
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

struct AhsaycbsReplicationReceiverCommandGuard;

impl RemediationModule<Request<'_>> for AhsaycbsReplicationReceiverCommandGuard {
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
        let _method = &request_line[..method_end];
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
        let t_end = target.iter().position(|&b| b == b' ').unwrap_or(target.len());
        if !&target[..t_end].has_suffix(b"UpdateReceivers.do") { return Ok(Decision::Continue); }
        static MARKS: [&[u8]; 3] = [b";", b"$(", b"`"];
        if MARKS.iter().any(|n| contains_signature(body, n))
        { return Ok(Decision::Refuse); }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AhsaycbsReplicationReceiverCommandGuard.evaluate(request, edits)
}

/// Match a complete, nonempty signature under ASCII case folding.
/// An empty body or a signature longer than the body has no matching window.
fn contains_signature(body: &[u8], signature: &[u8]) -> bool {
    !signature.is_empty() && body.windows(signature.len()).any(|window| window.eq_ignore_ascii_case(signature))
}

#[cfg(test)]
mod tests {
    use super::contains_signature;

    #[test]
    fn requires_a_complete_nonempty_window() {
        assert!(!contains_signature(b"", b"sample"));
        assert!(!contains_signature(b"sample", b""));
        assert!(!contains_signature(b"samp", b"sample"));
        assert!(contains_signature(b"Example SAMPLE", b"sample"));
    }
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
