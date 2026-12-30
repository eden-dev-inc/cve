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

/// Pause AVideo restream log additions on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/Live/view/Live_restreams_logs/add.json.php once, up to its path boundary.
    if target.len() < 50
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
        || target[13] != b'v'
        || target[14] != b'i'
        || target[15] != b'e'
        || target[16] != b'w'
        || target[17] != b'/'
        || target[18] != b'L'
        || target[19] != b'i'
        || target[20] != b'v'
        || target[21] != b'e'
        || target[22] != b'_'
        || target[23] != b'r'
        || target[24] != b'e'
        || target[25] != b's'
        || target[26] != b't'
        || target[27] != b'r'
        || target[28] != b'e'
        || target[29] != b'a'
        || target[30] != b'm'
        || target[31] != b's'
        || target[32] != b'_'
        || target[33] != b'l'
        || target[34] != b'o'
        || target[35] != b'g'
        || target[36] != b's'
        || target[37] != b'/'
        || target[38] != b'a'
        || target[39] != b'd'
        || target[40] != b'd'
        || target[41] != b'.'
        || target[42] != b'j'
        || target[43] != b's'
        || target[44] != b'o'
        || target[45] != b'n'
        || target[46] != b'.'
        || target[47] != b'p'
        || target[48] != b'h'
        || target[49] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 50 || target[50] == b'?' || target[50] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
