//! Atlassian Data Center Root-directory File Access Guard.
//!
//! refuse path-traversal byte sequences on any route
//! (CVE-2026-21589 shape).
//!
//! CVE-2026-21589: unauthenticated attackers read files inside the web
//! application root of Atlassian Data Center products. The traversal is
//! delivered through a file parameter on plugin routes (raw `../` inside the
//! request *path* is natively refused by Eden's ingress request-target
//! validation, so the delivery shape that reaches this boundary carries the
//! primitive in the query string). This module refuses any request whose
//! query string contains the parent-directory byte sequence `../` or its
//! percent-encoded form; ordinary query strings and paths pass unchanged.
//! no_std.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// The traversal primitive, plain and percent-encoded (case-insensitive).
const TRAVERSAL: &[u8] = b"../";
const TRAVERSAL_ENC: &[u8] = b"..%2f";
const TRAVERSAL_ENC_UPPER: &[u8] = b"..%2F";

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

struct AtlassianDataCenterRootDirectoryFileAccessGuard;

impl RemediationModule<Request<'_>> for AtlassianDataCenterRootDirectoryFileAccessGuard {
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
        let q_at = target.iter().position(|&b| b == b'?');
        let query = match q_at {
            Some(at) => &target[at + 1..],
            None => return Ok(Decision::Continue),
        };
        if find(query, TRAVERSAL).is_some()
            || find_ignore_case(query, TRAVERSAL_ENC).is_some()
            || find_ignore_case(query, TRAVERSAL_ENC_UPPER).is_some()
        {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    AtlassianDataCenterRootDirectoryFileAccessGuard.evaluate(request, edits)
}