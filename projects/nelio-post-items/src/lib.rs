// SPDX-License-Identifier: MIT
use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for the head, then decide without rewriting the request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No body decoder is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match one identifier between the root prefix and the terminal action.
fn selected(target: &[u8], route: &[u8], action: &[u8]) -> bool {
    let mut pos = 0;
    while pos < route.len() {
        if pos >= target.len() || target[pos].to_ascii_lowercase() != route[pos] {
            return false;
        }
        pos += 1;
    }
    let start = pos;
    while pos < target.len() && target[pos] != b'?' && target[pos] != b'/' {
        pos += 1;
    }
    if pos == start {
        return false;
    }
    let mut i = 0;
    while i < action.len() {
        if pos >= target.len() || target[pos].to_ascii_lowercase() != action[i] {
            return false;
        }
        i += 1;
        pos += 1;
    }
    if pos < target.len() && target[pos] == b'/' {
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?'
}

/// Suspend Nelio Content item operations at its public route.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.target()? {
        Availability::Ready(target)
            if selected(target, b"/nelio-content/v1/post/", b"/items") =>
        {
            Ok(Decision::Refuse)
        }
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
