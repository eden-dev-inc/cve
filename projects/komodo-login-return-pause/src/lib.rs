// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause Komodo login redirects.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let get = method.len() == 3 && method[0] == b'G' && method[1] == b'E' && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if !get && !head {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /login once, up to its path boundary.
    if target.len() < 6
        || target[0] != b'/'
        || target[1] != b'l'
        || target[2] != b'o'
        || target[3] != b'g'
        || target[4] != b'i'
        || target[5] != b'n'
    {
        return Ok(Decision::Continue);
    }
    let mut i = 6;
    if i < target.len() && target[i] == b'/' {
        i += 1;
    }
    if i == target.len() || target[i] != b'?' {
        return Ok(Decision::Continue);
    }
    i += 1;
    while i < target.len() {
        let start = i;
        while i < target.len() && target[i] != b'&' && target[i] != b'=' {
            i += 1;
        }
        if i - start == 6
            && target[start] == b'b'
            && target[start + 1] == b'a'
            && target[start + 2] == b'c'
            && target[start + 3] == b'k'
            && target[start + 4] == b't'
            && target[start + 5] == b'o'
        {
            return Ok(Decision::Refuse);
        }
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        if i < target.len() {
            i += 1;
        }
    }
    Ok(Decision::Continue)
}
