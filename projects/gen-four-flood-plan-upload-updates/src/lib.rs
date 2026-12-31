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

/// Pause Gen Technology Four Mountain Torrent Disaster Prevention and Control of Monitoring and Early Warning System flood plan file updates.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_gen_four_flood_plan_upload_updates(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_gen_four_flood_plan_upload_updates(target: &[u8]) -> bool {
    // Match /Duty/AjaxHandle/UploadFloodPlanFileUpdate.ashx.
    let mut index = 0;
    if target.len() - index < 47
        || target[index] != b'/'
        || target[index + 1] != b'D'
        || target[index + 2] != b'u'
        || target[index + 3] != b't'
        || target[index + 4] != b'y'
        || target[index + 5] != b'/'
        || target[index + 6] != b'A'
        || target[index + 7] != b'j'
        || target[index + 8] != b'a'
        || target[index + 9] != b'x'
        || target[index + 10] != b'H'
        || target[index + 11] != b'a'
        || target[index + 12] != b'n'
        || target[index + 13] != b'd'
        || target[index + 14] != b'l'
        || target[index + 15] != b'e'
        || target[index + 16] != b'/'
        || target[index + 17] != b'U'
        || target[index + 18] != b'p'
        || target[index + 19] != b'l'
        || target[index + 20] != b'o'
        || target[index + 21] != b'a'
        || target[index + 22] != b'd'
        || target[index + 23] != b'F'
        || target[index + 24] != b'l'
        || target[index + 25] != b'o'
        || target[index + 26] != b'o'
        || target[index + 27] != b'd'
        || target[index + 28] != b'P'
        || target[index + 29] != b'l'
        || target[index + 30] != b'a'
        || target[index + 31] != b'n'
        || target[index + 32] != b'F'
        || target[index + 33] != b'i'
        || target[index + 34] != b'l'
        || target[index + 35] != b'e'
        || target[index + 36] != b'U'
        || target[index + 37] != b'p'
        || target[index + 38] != b'd'
        || target[index + 39] != b'a'
        || target[index + 40] != b't'
        || target[index + 41] != b'e'
        || target[index + 42] != b'.'
        || target[index + 43] != b'a'
        || target[index + 44] != b's'
        || target[index + 45] != b'h'
        || target[index + 46] != b'x'
    {
        return false;
    }
    index += 47;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
