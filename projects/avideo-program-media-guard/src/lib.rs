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

/// Pause only the named AVideo program API selectors.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /plugin/API/get.json.php once, up to its path boundary.
    if target.len() < 24
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'l'
        || target[3] != b'u'
        || target[4] != b'g'
        || target[5] != b'i'
        || target[6] != b'n'
        || target[7] != b'/'
        || target[8] != b'A'
        || target[9] != b'P'
        || target[10] != b'I'
        || target[11] != b'/'
        || target[12] != b'g'
        || target[13] != b'e'
        || target[14] != b't'
        || target[15] != b'.'
        || target[16] != b'j'
        || target[17] != b's'
        || target[18] != b'o'
        || target[19] != b'n'
        || target[20] != b'.'
        || target[21] != b'p'
        || target[22] != b'h'
        || target[23] != b'p'
    {
        return Ok(Decision::Continue);
    }
    let mut i = 24;
    if i < target.len() && target[i] == b'/' {
        i += 1;
    }
    if i == target.len() || target[i] != b'?' {
        return Ok(Decision::Continue);
    }
    i += 1;
    while i < target.len() {
        let start = i;
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        // Match the complete APIName=video_from_program field.
        if i - start == 26
            && target[start] == b'A'
            && target[start + 1] == b'P'
            && target[start + 2] == b'I'
            && target[start + 3] == b'N'
            && target[start + 4] == b'a'
            && target[start + 5] == b'm'
            && target[start + 6] == b'e'
            && target[start + 7] == b'='
            && target[start + 8] == b'v'
            && target[start + 9] == b'i'
            && target[start + 10] == b'd'
            && target[start + 11] == b'e'
            && target[start + 12] == b'o'
            && target[start + 13] == b'_'
            && target[start + 14] == b'f'
            && target[start + 15] == b'r'
            && target[start + 16] == b'o'
            && target[start + 17] == b'm'
            && target[start + 18] == b'_'
            && target[start + 19] == b'p'
            && target[start + 20] == b'r'
            && target[start + 21] == b'o'
            && target[start + 22] == b'g'
            && target[start + 23] == b'r'
            && target[start + 24] == b'a'
            && target[start + 25] == b'm'
        {
            return Ok(Decision::Refuse);
        }
        // Match the complete APIName=audio_from_program field.
        if i - start == 26
            && target[start] == b'A'
            && target[start + 1] == b'P'
            && target[start + 2] == b'I'
            && target[start + 3] == b'N'
            && target[start + 4] == b'a'
            && target[start + 5] == b'm'
            && target[start + 6] == b'e'
            && target[start + 7] == b'='
            && target[start + 8] == b'a'
            && target[start + 9] == b'u'
            && target[start + 10] == b'd'
            && target[start + 11] == b'i'
            && target[start + 12] == b'o'
            && target[start + 13] == b'_'
            && target[start + 14] == b'f'
            && target[start + 15] == b'r'
            && target[start + 16] == b'o'
            && target[start + 17] == b'm'
            && target[start + 18] == b'_'
            && target[start + 19] == b'p'
            && target[start + 20] == b'r'
            && target[start + 21] == b'o'
            && target[start + 22] == b'g'
            && target[start + 23] == b'r'
            && target[start + 24] == b'a'
            && target[start + 25] == b'm'
        {
            return Ok(Decision::Refuse);
        }
        if i < target.len() {
            i += 1;
        }
    }
    Ok(Decision::Continue)
}
