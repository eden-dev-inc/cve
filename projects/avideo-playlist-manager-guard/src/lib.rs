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

/// Pause AVideo playlist management on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/PlayLists/managerPlaylists.php once, up to its path boundary.
    if target.len() < 38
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
        || target[18] != b'm'
        || target[19] != b'a'
        || target[20] != b'n'
        || target[21] != b'a'
        || target[22] != b'g'
        || target[23] != b'e'
        || target[24] != b'r'
        || target[25] != b'P'
        || target[26] != b'l'
        || target[27] != b'a'
        || target[28] != b'y'
        || target[29] != b'l'
        || target[30] != b'i'
        || target[31] != b's'
        || target[32] != b't'
        || target[33] != b's'
        || target[34] != b'.'
        || target[35] != b'p'
        || target[36] != b'h'
        || target[37] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 38 || target[38] == b'?' || target[38] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
