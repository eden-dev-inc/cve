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
    let target = match request.target()? {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }

    let path = &target[..end];

    if ambiguous_component(path) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

// Count dots only while a component could still be a dot name. Stop at
// the first non-dot. The next component starts with a clean count.
fn ambiguous_component(path: &[u8]) -> bool {
    let mut i = 0;
    while i < path.len() {
        let mut dots = 0;
        while i < path.len() && path[i] != b'/' && path[i] != b';' {
            if path[i] == b'.' {
                i += 1;
            } else if path.len() - i >= 3
                && path[i] == b'%'
                && path[i + 1] == b'2'
                && (path[i + 2] == b'E' || path[i + 2] == b'e')
            {
                i += 3;
            } else {
                dots = 0;
                break;
            }
            dots += 1;
            if dots > 2 {
                break;
            }
        }
        if dots == 1 || dots == 2 {
            return true;
        }
        while i < path.len() && path[i] != b'/' {
            i += 1;
        }
        if i < path.len() {
            i += 1;
        }
    }
    false
}
