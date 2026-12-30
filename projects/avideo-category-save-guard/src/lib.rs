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

/// Pause AVideo predefined category changes on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/PredefinedCategory/page/editorSave.php once, up to its path boundary.
    if target.len() < 46
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'l'
        || target[3] != b'u'
        || target[4] != b'g'
        || target[5] != b'i'
        || target[6] != b'n'
        || target[7] != b'/'
        || target[8] != b'P'
        || target[9] != b'r'
        || target[10] != b'e'
        || target[11] != b'd'
        || target[12] != b'e'
        || target[13] != b'f'
        || target[14] != b'i'
        || target[15] != b'n'
        || target[16] != b'e'
        || target[17] != b'd'
        || target[18] != b'C'
        || target[19] != b'a'
        || target[20] != b't'
        || target[21] != b'e'
        || target[22] != b'g'
        || target[23] != b'o'
        || target[24] != b'r'
        || target[25] != b'y'
        || target[26] != b'/'
        || target[27] != b'p'
        || target[28] != b'a'
        || target[29] != b'g'
        || target[30] != b'e'
        || target[31] != b'/'
        || target[32] != b'e'
        || target[33] != b'd'
        || target[34] != b'i'
        || target[35] != b't'
        || target[36] != b'o'
        || target[37] != b'r'
        || target[38] != b'S'
        || target[39] != b'a'
        || target[40] != b'v'
        || target[41] != b'e'
        || target[42] != b'.'
        || target[43] != b'p'
        || target[44] != b'h'
        || target[45] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 46 || target[46] == b'?' || target[46] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
