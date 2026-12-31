// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The guard retains no request data.
pub const STATE_BYTES: u32 = 0;
/// This control never changes bytes.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The ordinary HTTP/1 request head is sufficient.
pub const REQUIRED_INPUTS: u64 = 0;

/// Apply the documented restriction on a dedicated, root-mounted listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if !(method == b"PUT") {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    if end > 1 && target[end - 1] == b'/' {
        end -= 1;
    }
    let path = &target[..end];

    if route(path, b"/api/media-sources/:") {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

// A colon marks exactly one nonempty component in these fixed templates.
// Literal components must match byte for byte. There is no backtracking.
fn route(path: &[u8], pattern: &[u8]) -> bool {
    let mut pos = 0;
    let mut cursor = 0;
    while cursor < pattern.len() {
        if pattern[cursor] == b':' {
            let start = pos;
            while pos < path.len() && path[pos] != b'/' {
                pos += 1;
            }
            if pos == start {
                return false;
            }
        } else {
            if pos == path.len() || path[pos] != pattern[cursor] {
                return false;
            }
            pos += 1;
        }
        cursor += 1;
    }
    pos == path.len()
}
