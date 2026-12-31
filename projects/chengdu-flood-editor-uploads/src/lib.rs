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

/// Pause Chengdu Flash Flood Disaster Monitoring and Warning System editor uploads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_chengdu_flood_editor_uploads(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_chengdu_flood_editor_uploads(target: &[u8]) -> bool {
    // Match /App_Resource/UEditor/server/upload.aspx.
    let mut index = 0;
    if target.len() - index < 40
        || target[index] != b'/'
        || target[index + 1] != b'A'
        || target[index + 2] != b'p'
        || target[index + 3] != b'p'
        || target[index + 4] != b'_'
        || target[index + 5] != b'R'
        || target[index + 6] != b'e'
        || target[index + 7] != b's'
        || target[index + 8] != b'o'
        || target[index + 9] != b'u'
        || target[index + 10] != b'r'
        || target[index + 11] != b'c'
        || target[index + 12] != b'e'
        || target[index + 13] != b'/'
        || target[index + 14] != b'U'
        || target[index + 15] != b'E'
        || target[index + 16] != b'd'
        || target[index + 17] != b'i'
        || target[index + 18] != b't'
        || target[index + 19] != b'o'
        || target[index + 20] != b'r'
        || target[index + 21] != b'/'
        || target[index + 22] != b's'
        || target[index + 23] != b'e'
        || target[index + 24] != b'r'
        || target[index + 25] != b'v'
        || target[index + 26] != b'e'
        || target[index + 27] != b'r'
        || target[index + 28] != b'/'
        || target[index + 29] != b'u'
        || target[index + 30] != b'p'
        || target[index + 31] != b'l'
        || target[index + 32] != b'o'
        || target[index + 33] != b'a'
        || target[index + 34] != b'd'
        || target[index + 35] != b'.'
        || target[index + 36] != b'a'
        || target[index + 37] != b's'
        || target[index + 38] != b'p'
        || target[index + 39] != b'x'
    {
        return false;
    }
    index += 40;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
