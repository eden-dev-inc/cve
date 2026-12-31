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

/// Suspend initiation of Homarr MCP authorization.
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
    // Compare /api/mcp/oauth/authorize once, up to its path boundary.
    if target.len() < 24
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'm'
        || target[6] != b'c'
        || target[7] != b'p'
        || target[8] != b'/'
        || target[9] != b'o'
        || target[10] != b'a'
        || target[11] != b'u'
        || target[12] != b't'
        || target[13] != b'h'
        || target[14] != b'/'
        || target[15] != b'a'
        || target[16] != b'u'
        || target[17] != b't'
        || target[18] != b'h'
        || target[19] != b'o'
        || target[20] != b'r'
        || target[21] != b'i'
        || target[22] != b'z'
        || target[23] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 24 || target[24] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[24] == b'/' && (target.len() == 25 || target[25] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
