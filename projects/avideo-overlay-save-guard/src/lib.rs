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

/// Pause AVideo video logo overlay changes on its dedicated plugin script.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/VideoLogoOverlay/page/editorSave.php once, up to its path boundary.
    if target.len() < 44
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'l'
        || target[3] != b'u'
        || target[4] != b'g'
        || target[5] != b'i'
        || target[6] != b'n'
        || target[7] != b'/'
        || target[8] != b'V'
        || target[9] != b'i'
        || target[10] != b'd'
        || target[11] != b'e'
        || target[12] != b'o'
        || target[13] != b'L'
        || target[14] != b'o'
        || target[15] != b'g'
        || target[16] != b'o'
        || target[17] != b'O'
        || target[18] != b'v'
        || target[19] != b'e'
        || target[20] != b'r'
        || target[21] != b'l'
        || target[22] != b'a'
        || target[23] != b'y'
        || target[24] != b'/'
        || target[25] != b'p'
        || target[26] != b'a'
        || target[27] != b'g'
        || target[28] != b'e'
        || target[29] != b'/'
        || target[30] != b'e'
        || target[31] != b'd'
        || target[32] != b'i'
        || target[33] != b't'
        || target[34] != b'o'
        || target[35] != b'r'
        || target[36] != b'S'
        || target[37] != b'a'
        || target[38] != b'v'
        || target[39] != b'e'
        || target[40] != b'.'
        || target[41] != b'p'
        || target[42] != b'h'
        || target[43] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 44 || target[44] == b'?' || target[44] == b'/' {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
