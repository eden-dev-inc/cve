//! Tomcat Partial PUT Path Guard
//!
//! Gabriel case module: session-store collision refusal for CVE-2025-24813.
//!
//! Tier-2 remediation for the Tomcat CVE-2025-24813 delivery shape: on the
//! upload routes, refuse only writes whose upload name collides with the
//! serialized-session store (`.session` suffix — the deserialization sink).
//! Ordinary uploads of any other name continue unchanged, preserving the
//! write capability (zero false positives). This no_std module owns no
//! storage, allocator, background work, or persistent state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Upload routes in scope (the write-enabled default servlet surface).
const ROUTES: [&[u8]; 2] = [b"PUT /uploads/", b"POST /uploads/"];

/// The store-collision suffix this module refuses on those routes.
const SESSION_SUFFIX: &[u8] = b".session";

/// Stateless rule: refuse .session-named writes on upload routes.
struct TomcatPartialPutPathGuard;

fn request_line(head: &[u8]) -> &[u8] {
    let end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let end = if end > 0 && head[end - 1] == b'\r' { end - 1 } else { end };
    &head[..end]
}

impl RemediationModule<Request<'_>> for TomcatPartialPutPathGuard {
    /// Wait for the complete head, then refuse only session-collision names.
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
        let line = request_line(head);
        let mut matched = false;
        for route in ROUTES {
            if line.has_prefix(route) {
                matched = true;
                break;
            }
        }
        if !matched {
            return Ok(Decision::Continue);
        }
        // The upload name is the path segment after /uploads/, up to the space
        // that starts the HTTP-version token (never part of the name).
        let rest = &line[b"/uploads/".len()..];
        let name_len = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        if rest[..name_len].has_suffix(SESSION_SUFFIX) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    TomcatPartialPutPathGuard.evaluate(request, edits)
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
