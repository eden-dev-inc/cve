//! AJ-Report Share-token RCE Guard.
//!
//! refuse share-token dataSet code-execution shape (CVE-2026-120209 shape)
//!
//! CVE-2026-120209: AJ-Report's Share-Token JWT secret is hard-coded;
//! a Share-Token request with reportCode dataSet executes code.
//! This module refuses share-route bodies carrying the dataSet
//! reportCode execution shape; ordinary reports pass unchanged. no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Route prefix in scope.
const ROUTE: &[u8] = b"/report/";

/// The byte primitives this module refuses on that route.
static HEAD_NEEDLES: [&[u8]; 1] = [b"Share-Token:"];
static NEEDLES: [&[u8]; 1] = [b"\"dataSet\""];


fn find_ignore_case_vol(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        let mut same = true;
        while j < needle.len() {
            let h = haystack[i + j];
            let n = needle[j];
            if h.to_ascii_lowercase() != n.to_ascii_lowercase() {
                same = false;
                break;
            }
            j += 1;
        }
        if same {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let mut j = 0usize;
        let mut same = true;
        while j < needle.len() {
            if haystack[i + j] != needle[j] {
                same = false;
                break;
            }
            j += 1;
        }
        if same {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_ignore_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() || needle.is_empty() {
        return None;
    }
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
        if same {
            return Some(i);
        }
        i += 1;
    }
    None
}

struct AjReportShareTokenRceGuard;

impl RemediationModule<Request<'_>> for AjReportShareTokenRceGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        let head = message.prefix();
        let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
        let request_line = &head[..line_end];
        let path_at = request_line.iter().position(|&b| b == b' ').unwrap_or(request_line.len());
        let target = &request_line[path_at + 1..];
        if !target.has_prefix(ROUTE) {
            return Ok(Decision::Continue);
        }
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let mut head_hit = false;
        let mut body_hit = false;
        for n in HEAD_NEEDLES.iter() {
            if find_ignore_case(head, n).is_some() {
                head_hit = true;
            }
        }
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
        for n in NEEDLES.iter() {
            if find_ignore_case(body, n).is_some() {
                body_hit = true;
            }
        }
        if head_hit && body_hit {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AjReportShareTokenRceGuard.evaluate(request, edits)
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
