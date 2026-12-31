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

/// Pause AVideo playlist embedding on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/PlayLists/embed.php once, up to its path boundary.
    if target.len() < 27
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'l'
        || target[3] != b'u'
        || target[4] != b'g'
        || target[5] != b'i'
        || target[6] != b'n'
        || target[7] != b'/'
        || target[8] != b'P'
        || target[9] != b'l'
        || target[10] != b'a'
        || target[11] != b'y'
        || target[12] != b'L'
        || target[13] != b'i'
        || target[14] != b's'
        || target[15] != b't'
        || target[16] != b's'
        || target[17] != b'/'
        || target[18] != b'e'
        || target[19] != b'm'
        || target[20] != b'b'
        || target[21] != b'e'
        || target[22] != b'd'
        || target[23] != b'.'
        || target[24] != b'p'
        || target[25] != b'h'
        || target[26] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 27 || target[27] == b'?' || target[27] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
