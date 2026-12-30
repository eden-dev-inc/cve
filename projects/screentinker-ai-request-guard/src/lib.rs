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

/// Compare the exact root route before the query, allowing one final slash.
fn selected(target: &[u8], route: &[u8]) -> bool {
    let mut pos = 0;
    while pos < route.len() {
        if pos >= target.len() || target[pos] != route[pos] {
            return false;
        }
        pos += 1;
    }
    if pos < target.len() && target[pos] == b'/' {
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?'
}

/// Pause model queries and design generation on the public editor.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.method()? {
        Availability::Ready(method) => {
            if method.len() != 4
                || method[0] != b'P'
                || method[1] != b'O'
                || method[2] != b'S'
                || method[3] != b'T'
            {
                return Ok(Decision::Continue);
            }
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    }
    match request.target()? {
        Availability::Ready(target)
            if selected(target, b"/api/ai/models")
                || selected(target, b"/api/ai/generate-design") =>
        {
            Ok(Decision::Refuse)
        }
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
