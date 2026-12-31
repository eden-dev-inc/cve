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

/// Pause IceHrm upload page access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_icehrm_file_upload_page(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_icehrm_file_upload_page(target: &[u8]) -> bool {
    // Match /icehrm/app/fileupload_page.php.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'i'
        || target[index + 2] != b'c'
        || target[index + 3] != b'e'
        || target[index + 4] != b'h'
        || target[index + 5] != b'r'
        || target[index + 6] != b'm'
        || target[index + 7] != b'/'
        || target[index + 8] != b'a'
        || target[index + 9] != b'p'
        || target[index + 10] != b'p'
        || target[index + 11] != b'/'
        || target[index + 12] != b'f'
        || target[index + 13] != b'i'
        || target[index + 14] != b'l'
        || target[index + 15] != b'e'
        || target[index + 16] != b'u'
        || target[index + 17] != b'p'
        || target[index + 18] != b'l'
        || target[index + 19] != b'o'
        || target[index + 20] != b'a'
        || target[index + 21] != b'd'
        || target[index + 22] != b'_'
        || target[index + 23] != b'p'
        || target[index + 24] != b'a'
        || target[index + 25] != b'g'
        || target[index + 26] != b'e'
        || target[index + 27] != b'.'
        || target[index + 28] != b'p'
        || target[index + 29] != b'h'
        || target[index + 30] != b'p'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
