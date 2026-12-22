//! Gogs Contents Symlink Guard.
//!
//! refuse repository-root-escaping paths in the Gogs
//! contents API (CVE-2025-8110 shape).
//!
//! CVE-2025-8110: Gogs' file update (PutContents) API follows repository
//! symlinks, letting a repository writer overwrite files outside the
//! repository (e.g. via a symlink or an absolute target) and execute code
//! locally. This module refuses contents-API write bodies whose path member
//! escapes the repository root — an absolute path or a `..` segment — while
//! ordinary in-repository writes pass unchanged. Honest residual: an
//! in-repository symlink whose target the backend follows without this
//! module's knowledge is a backend responsibility (stated in the study).
//! no_std.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// The API route in scope (any method writes on it).
const ROUTE: &[u8] = b"/api/v1/repos/";

/// The route suffix this policy keys on.
const SUFFIX: &[u8] = b"/contents/";

/// The path member whose value is inspected.
const PATH_MEMBER: &[u8] = b"\"path\"";

/// Escape primitives refused in that value.
const ESCAPE_ABS: &[u8] = b"\"/";
const ESCAPE_DOTDOT: &[u8] = b"../";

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

struct GogsContentsSymlinkGuard;

impl RemediationModule<Request<'_>> for GogsContentsSymlinkGuard {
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
        // PUT/POST writes on the contents API.
        let method_ok = request_line.has_prefix(b"POST ") || request_line.has_prefix(b"PUT ");
        if !method_ok || find(request_line, ROUTE).is_none() || find(request_line, SUFFIX).is_none() {
            return Ok(Decision::Continue);
        }
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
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
        // Inspect the path member's JSON string value (path JSON-quoted).
        let Some(at) = find(body, PATH_MEMBER) else {
            return Ok(Decision::Continue);
        };
        let value = &body[at + PATH_MEMBER.len()..];
        if find(value, ESCAPE_ABS).is_some() || find(value, ESCAPE_DOTDOT).is_some() {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    GogsContentsSymlinkGuard.evaluate(request, edits)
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
