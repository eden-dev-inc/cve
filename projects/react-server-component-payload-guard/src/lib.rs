//! React Server Component Payload Guard
//!
//! Gabriel case module: RSC typed-array channel refusal for CVE-2026-126187.
//!
//! Tier-2 remediation for the React Server Components CVE-2026-126187
//! delivery shape: on the decode route, refuse only multipart flight bodies
//! whose rows reference binary `$B` form-field channels (the typed-array
//! materialization primitive driving the vulnerable decoder). Benign multipart
//! form submissions and all string flights continue unchanged, preserving the
//! decode capability (zero false positives). This no_std module owns no
//! storage, allocator, background work, or persistent state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Decode route in scope.
const PREFIX: &[u8] = b"POST /action ";

/// The multipart media type whose $B channel is the primitive.
const MULTIPART: &[u8] = b"multipart/form-data";

/// A `$B` row reference inside a multipart flight body.
const ROW_REF: &[u8] = b"\"$B";

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| haystack[i..i + needle.len()].equal_bytes(needle))
}

/// Stateless rule: refuse $B-referencing multipart flights on the decode route.
struct ReactServerComponentPayloadGuard;

impl RemediationModule<Request<'_>> for ReactServerComponentPayloadGuard {
    /// Wait for the complete body, then refuse only $B-referencing multipart.
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.prefix().has_prefix(PREFIX) {
            return Ok(Decision::Continue);
        }
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let head = message.prefix();
        if find(head, MULTIPART).is_none() {
            // String flights and other media types: the advisory's channel is
            // multipart-only; preserve them unchanged.
            return Ok(Decision::Continue);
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
        if find(body, ROW_REF).is_some() {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    ReactServerComponentPayloadGuard.evaluate(request, edits)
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
