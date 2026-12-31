// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 target is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause AVideo live stream lookup on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/Live/latestOrLive.php once, up to its path boundary.
    if target.len() < 29
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'l'
        || target[3] != b'u'
        || target[4] != b'g'
        || target[5] != b'i'
        || target[6] != b'n'
        || target[7] != b'/'
        || target[8] != b'L'
        || target[9] != b'i'
        || target[10] != b'v'
        || target[11] != b'e'
        || target[12] != b'/'
        || target[13] != b'l'
        || target[14] != b'a'
        || target[15] != b't'
        || target[16] != b'e'
        || target[17] != b's'
        || target[18] != b't'
        || target[19] != b'O'
        || target[20] != b'r'
        || target[21] != b'L'
        || target[22] != b'i'
        || target[23] != b'v'
        || target[24] != b'e'
        || target[25] != b'.'
        || target[26] != b'p'
        || target[27] != b'h'
        || target[28] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 29 || target[29] == b'?' || target[29] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
