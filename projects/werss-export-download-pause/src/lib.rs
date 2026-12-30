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

/// Pause WeRSS export downloads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_download_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_download_0(target: &[u8]) -> bool {
    // Match /api/v1/wx/tools/export/download.
    let mut index = 0;
    if target.len() - index < 32
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'w'
        || target[index + 9] != b'x'
        || target[index + 10] != b'/'
        || target[index + 11] != b't'
        || target[index + 12] != b'o'
        || target[index + 13] != b'o'
        || target[index + 14] != b'l'
        || target[index + 15] != b's'
        || target[index + 16] != b'/'
        || target[index + 17] != b'e'
        || target[index + 18] != b'x'
        || target[index + 19] != b'p'
        || target[index + 20] != b'o'
        || target[index + 21] != b'r'
        || target[index + 22] != b't'
        || target[index + 23] != b'/'
        || target[index + 24] != b'd'
        || target[index + 25] != b'o'
        || target[index + 26] != b'w'
        || target[index + 27] != b'n'
        || target[index + 28] != b'l'
        || target[index + 29] != b'o'
        || target[index + 30] != b'a'
        || target[index + 31] != b'd'
    {
        return false;
    }
    index += 32;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
