//! Pause Vanilla Cookbook recipe image retrieval (CVE-2026-141332).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare one nonempty segment for each colon in the route.
fn selected(path: &[u8], route: &[u8]) -> bool {
    let mut pos = 0;
    let mut i = 0;
    while i < route.len() {
        if route[i] == b':' {
            let start = pos;
            while pos < path.len() && path[pos] != b'/' {
                pos += 1;
            }
            if start == pos {
                return false;
            }
        } else {
            if pos >= path.len() || path[pos] != route[i] {
                return false;
            }
            pos += 1;
        }
        i += 1;
    }
    pos == path.len()
}

/// Leave unrelated operations available and ignore query values.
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
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    if end > 0 && target[end - 1] == b'/' {
        end -= 1;
    }
    let path = &target[..end];
    if (method == b"GET" || method == b"HEAD") && selected(path, b"/api/recipe/image/:")
    {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
