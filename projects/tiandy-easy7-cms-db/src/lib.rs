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

/// Pause Tiandy Easy7 CMS Windows database data requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_tiandy_easy7_cms_db(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_tiandy_easy7_cms_db(target: &[u8]) -> bool {
    // Match /Easy7/apps/WebService/GetDBData.jsp.
    let mut index = 0;
    if target.len() - index < 36
        || target[index] != b'/'
        || target[index + 1] != b'E'
        || target[index + 2] != b'a'
        || target[index + 3] != b's'
        || target[index + 4] != b'y'
        || target[index + 5] != b'7'
        || target[index + 6] != b'/'
        || target[index + 7] != b'a'
        || target[index + 8] != b'p'
        || target[index + 9] != b'p'
        || target[index + 10] != b's'
        || target[index + 11] != b'/'
        || target[index + 12] != b'W'
        || target[index + 13] != b'e'
        || target[index + 14] != b'b'
        || target[index + 15] != b'S'
        || target[index + 16] != b'e'
        || target[index + 17] != b'r'
        || target[index + 18] != b'v'
        || target[index + 19] != b'i'
        || target[index + 20] != b'c'
        || target[index + 21] != b'e'
        || target[index + 22] != b'/'
        || target[index + 23] != b'G'
        || target[index + 24] != b'e'
        || target[index + 25] != b't'
        || target[index + 26] != b'D'
        || target[index + 27] != b'B'
        || target[index + 28] != b'D'
        || target[index + 29] != b'a'
        || target[index + 30] != b't'
        || target[index + 31] != b'a'
        || target[index + 32] != b'.'
        || target[index + 33] != b'j'
        || target[index + 34] != b's'
        || target[index + 35] != b'p'
    {
        return false;
    }
    index += 36;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
