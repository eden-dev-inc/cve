// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause AIKTP REST synchronization.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if matches_checktoken_0(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_createpost_1(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_doupdatepostwithimageurl_2(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_douploadimagetowp_3(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_checktoken_0(target: &[u8]) -> bool {
    // Match /wp-json/aiktp/checkToken.
    let mut index = 0;
    if target.len() - index < 25
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'i'
        || target[index + 11] != b'k'
        || target[index + 12] != b't'
        || target[index + 13] != b'p'
        || target[index + 14] != b'/'
        || target[index + 15] != b'c'
        || target[index + 16] != b'h'
        || target[index + 17] != b'e'
        || target[index + 18] != b'c'
        || target[index + 19] != b'k'
        || target[index + 20] != b'T'
        || target[index + 21] != b'o'
        || target[index + 22] != b'k'
        || target[index + 23] != b'e'
        || target[index + 24] != b'n'
    {
        return false;
    }
    index += 25;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_createpost_1(target: &[u8]) -> bool {
    // Match /wp-json/aiktp/createpost.
    let mut index = 0;
    if target.len() - index < 25
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'i'
        || target[index + 11] != b'k'
        || target[index + 12] != b't'
        || target[index + 13] != b'p'
        || target[index + 14] != b'/'
        || target[index + 15] != b'c'
        || target[index + 16] != b'r'
        || target[index + 17] != b'e'
        || target[index + 18] != b'a'
        || target[index + 19] != b't'
        || target[index + 20] != b'e'
        || target[index + 21] != b'p'
        || target[index + 22] != b'o'
        || target[index + 23] != b's'
        || target[index + 24] != b't'
    {
        return false;
    }
    index += 25;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_doupdatepostwithimageurl_2(target: &[u8]) -> bool {
    // Match /wp-json/aiktp/doUpdatePostWithImageURL.
    let mut index = 0;
    if target.len() - index < 39
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'i'
        || target[index + 11] != b'k'
        || target[index + 12] != b't'
        || target[index + 13] != b'p'
        || target[index + 14] != b'/'
        || target[index + 15] != b'd'
        || target[index + 16] != b'o'
        || target[index + 17] != b'U'
        || target[index + 18] != b'p'
        || target[index + 19] != b'd'
        || target[index + 20] != b'a'
        || target[index + 21] != b't'
        || target[index + 22] != b'e'
        || target[index + 23] != b'P'
        || target[index + 24] != b'o'
        || target[index + 25] != b's'
        || target[index + 26] != b't'
        || target[index + 27] != b'W'
        || target[index + 28] != b'i'
        || target[index + 29] != b't'
        || target[index + 30] != b'h'
        || target[index + 31] != b'I'
        || target[index + 32] != b'm'
        || target[index + 33] != b'a'
        || target[index + 34] != b'g'
        || target[index + 35] != b'e'
        || target[index + 36] != b'U'
        || target[index + 37] != b'R'
        || target[index + 38] != b'L'
    {
        return false;
    }
    index += 39;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_douploadimagetowp_3(target: &[u8]) -> bool {
    // Match /wp-json/aiktp/doUploadImageToWP.
    let mut index = 0;
    if target.len() - index < 32
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'i'
        || target[index + 11] != b'k'
        || target[index + 12] != b't'
        || target[index + 13] != b'p'
        || target[index + 14] != b'/'
        || target[index + 15] != b'd'
        || target[index + 16] != b'o'
        || target[index + 17] != b'U'
        || target[index + 18] != b'p'
        || target[index + 19] != b'l'
        || target[index + 20] != b'o'
        || target[index + 21] != b'a'
        || target[index + 22] != b'd'
        || target[index + 23] != b'I'
        || target[index + 24] != b'm'
        || target[index + 25] != b'a'
        || target[index + 26] != b'g'
        || target[index + 27] != b'e'
        || target[index + 28] != b'T'
        || target[index + 29] != b'o'
        || target[index + 30] != b'W'
        || target[index + 31] != b'P'
    {
        return false;
    }
    index += 32;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
