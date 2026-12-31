//! Pause Quivr chat history, deletion and answers (CVE-2026-82284).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;


/// A star represents exactly one nonempty path segment.
fn selected(target: &[u8], route: &[u8]) -> bool {
    let mut pos = 0;
    let mut idx = 0;
    while idx < route.len() {
        if pos >= target.len() {
            return false;
        }
        if route[idx] == b'*' {
            let start = pos;
            while pos < target.len() && target[pos] != b'/' && target[pos] != b'?' {
                pos += 1;
            }
            if start == pos {
                return false;
            }
        } else {
            if target[pos] != route[idx] {
                return false;
            }
            pos += 1;
        }
        idx += 1;
    }
    if pos < target.len() && target[pos] == b'/' {
        pos += 1;
    }
    pos == target.len() || target[pos] == b'?'
}

/// Pause only the named operation on its dedicated listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(m) => m,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if (matches!(method, b"GET" | b"HEAD")
            && (selected(target, b"/chat/*/history")))
        || (matches!(method, b"DELETE")
            && (selected(target, b"/chat/*")))
        || (matches!(method, b"POST")
            && (selected(target, b"/chat/*/question/answer")))
    {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
