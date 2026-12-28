// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The guard uses no persistent state.
pub const STATE_BYTES: u32 = 0;
/// Inspect the request head and either forward it intact or stop it.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No additional inputs are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause the documented operation on a dedicated origin-form HTTP/1 listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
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
    if (method == b"PUT" && matches_path(path, b"/magic/system/auth/change-password"))
    {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_path(path: &[u8], expected: &[u8]) -> bool {
    if path.len() != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < path.len() {
        if path[i] != expected[i] {
            return false;
        }
        i += 1;
    }
    true
}
