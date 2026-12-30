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
        if pos >= target.len() || target[pos].to_ascii_lowercase() != route[pos] {
            return false;
        }
        pos += 1;
    }
    if pos < target.len() && target[pos] == b'/' {
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?'
}

/// Pause setup assistant reads and the two published submission routes.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let read = match request.method()? {
        Availability::Ready(method) => {
            let get = method.len() == 3
                && method[0] == b'G'
                && method[1] == b'E'
                && method[2] == b'T';
            let head = method.len() == 4
                && method[0] == b'H'
                && method[1] == b'E'
                && method[2] == b'A'
                && method[3] == b'D';
            let post = method.len() == 4
                && method[0] == b'P'
                && method[1] == b'O'
                && method[2] == b'S'
                && method[3] == b'T';
            if !post && !get && !head {
                return Ok(Decision::Continue);
            }
            get || head
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    match request.target()? {
        Availability::Ready(target) if read => {
            if selected(target, b"/wp-json/everest-forms/v1/site-assistant") {
                Ok(Decision::Refuse)
            } else {
                Ok(Decision::Continue)
            }
        }
        Availability::Ready(target)
            if selected(target, b"/wp-json/everest-forms/v1/site-assistant/skip-setup")
                || selected(target, b"/wp-json/everest-forms/v1/site-assistant/test-email") =>
        {
            Ok(Decision::Refuse)
        }
        Availability::Ready(_) => Ok(Decision::Continue),
        Availability::NeedMore => Ok(Decision::NeedMore),
        Availability::Unavailable => Ok(Decision::Refuse),
    }
}
