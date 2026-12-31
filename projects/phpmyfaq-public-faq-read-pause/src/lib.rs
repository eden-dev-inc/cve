// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Keep no state between requests.
pub const STATE_BYTES: u32 = 0;
/// Pause a scoped operation once the request target becomes available.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the visible request target is used.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match a canonical route. Each # matches one nonempty path segment.
fn matches_path(path: &[u8], route: &[u8], descendants: bool) -> bool {
    let mut offset = 0;
    let mut index = 0;
    while index < route.len() {
        if offset == path.len() {
            return false;
        }
        if route[index] == b'#' {
            if path[offset] == b'/' {
                return false;
            }
            while offset < path.len() && path[offset] != b'/' {
                offset += 1;
            }
        } else {
            if path[offset] != route[index] {
                return false;
            }
            offset += 1;
        }
        index += 1;
    }
    offset == path.len() || (path[offset] == b'/' && (descendants || offset + 1 == path.len()))
}

/// Suspend phpMyFAQ public FAQ lookups while the affected service is being updated.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if target.is_empty() || target[0] != b'/' {
        return Ok(Decision::Refuse);
    }
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    let path = &target[..end];
    if (method == b"GET" || method == b"HEAD") && matches_path(path, b"/api/v3.1/faq/#/#", false) {
        return Ok(Decision::Refuse);
    }
    if (method == b"GET" || method == b"HEAD") && matches_path(path, b"/api/v3.1/faqs/tags/#", false) {
        return Ok(Decision::Refuse);
    }
    if (method == b"GET" || method == b"HEAD") && matches_path(path, b"/api/v4.0/faqs/tags/#", false) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
