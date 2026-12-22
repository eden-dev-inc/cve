//! Log4j JNDI Lookup Guard
//!
//! Gabriel case module: precise JNDI-lookup redaction for a finite HTTP/1.1 workflow.
//!
//! Tier-2 remediation for CVE-2021-44228-style deliveries: scan the complete
//! request body for the `${jndi:` lookup primitive and redact exactly those
//! marker bytes, preserving every other byte of the log entry. Benign bodies
//! pass unchanged (zero false positives); bodies carrying the primitive are
//! edited, not refused. This no_std module owns no storage, allocator,
//! background work, or persistent state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule, EDIT};
use eden_gateway_remediation::http1::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE | EDIT;
pub const REQUIRED_INPUTS: u64 = 0;

/// Exact request line admitted by this module's finite workflow.
const REQUEST_LINE: &[u8] = b"POST /api/log HTTP/1.1\r\n";

/// The lookup primitive this module redacts, byte-exact.
const JNDI_MARKER: &[u8] = b"${jndi:";

/// Neutral text replacing each redacted marker occurrence.
const REDACTION: &[u8] = b"[jndi-redacted]";

/// Stateless precise rule: redact the JNDI lookup primitive, preserve the rest.
struct Log4jJndiLookupGuard;

/// Find the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| haystack[i..i + needle.len()].equal_bytes(needle))
}

impl RemediationModule<Request<'_>> for Log4jJndiLookupGuard {
    /// Wait for a qualified head and the complete body, then scan and propose
    /// exact byte edits for every marker occurrence. Other request lines and
    /// marker-free bodies continue unchanged.
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let header_count = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let _ = header_count;
        let message = request.message();
        if !message.prefix().has_prefix(REQUEST_LINE) {
            return Ok(Decision::Continue);
        }
        let body_range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let body = match message.bytes(body_range)? {
            Availability::Ready(bytes) => bytes,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };

        // Propose one exact replacement per marker occurrence; ranges remain
        // relative to the original unmodified message, shifting forward as the
        // host applies prior edits in order.
        let mut offset = 0usize;
        let mut found = 0usize;
        while let Some(at) = find(&body[offset..], JNDI_MARKER) {
            let start = offset + at;
            let end = start + JNDI_MARKER.len();
            edits.replace(body_range.start + (start as u32), body_range.start + (end as u32), REDACTION)?;
            found += 1;
            offset = end;
        }
        if found == 0 {
            return Ok(Decision::Continue);
        }
        Ok(Decision::Edit)
    }
}

/// Exact v3 C table with capabilities 15, zero state, and no helper requirements.

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    Log4jJndiLookupGuard.evaluate(request, edits)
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
