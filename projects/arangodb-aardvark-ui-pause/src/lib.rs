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
    // ArangoDB accepts the database as one leading path segment.
    let mut path = path;
    if starts(path, b"/_db/") {
        let mut i = 5;
        while i < path.len() && path[i] != b'/' {
            i += 1;
        }
        if i == 5 || i == path.len() {
            return Ok(Decision::Continue);
        }
        path = &path[i..];
    }
    if starts(path, b"/_admin/aardvark") && (path.len() == 16 || path[16] == b'/') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn starts(path: &[u8], name: &[u8]) -> bool {
    if path.len() < name.len() {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        if path[i] != name[i] {
            return false;
        }
        i += 1;
    }
    true
}
