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

/// Pause Chengdu Flash Flood Disaster Monitoring and Warning System AJAX file uploads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_chengdu_flood_ajax_uploads(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_chengdu_flood_ajax_uploads(target: &[u8]) -> bool {
    // Match /Controller/Ajaxfileupload.ashx.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'C'
        || target[index + 2] != b'o'
        || target[index + 3] != b'n'
        || target[index + 4] != b't'
        || target[index + 5] != b'r'
        || target[index + 6] != b'o'
        || target[index + 7] != b'l'
        || target[index + 8] != b'l'
        || target[index + 9] != b'e'
        || target[index + 10] != b'r'
        || target[index + 11] != b'/'
        || target[index + 12] != b'A'
        || target[index + 13] != b'j'
        || target[index + 14] != b'a'
        || target[index + 15] != b'x'
        || target[index + 16] != b'f'
        || target[index + 17] != b'i'
        || target[index + 18] != b'l'
        || target[index + 19] != b'e'
        || target[index + 20] != b'u'
        || target[index + 21] != b'p'
        || target[index + 22] != b'l'
        || target[index + 23] != b'o'
        || target[index + 24] != b'a'
        || target[index + 25] != b'd'
        || target[index + 26] != b'.'
        || target[index + 27] != b'a'
        || target[index + 28] != b's'
        || target[index + 29] != b'h'
        || target[index + 30] != b'x'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
