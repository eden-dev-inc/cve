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

/// Pause Quickcreator for WordPress direct access to the published file.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_quickcreator_public_file(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_quickcreator_public_file(target: &[u8]) -> bool {
    // Match /wp-content/plugins/quickcreator/dupasrala.txt.
    let mut index = 0;
    if target.len() - index < 46
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'c'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b'n'
        || target[index + 10] != b't'
        || target[index + 11] != b'/'
        || target[index + 12] != b'p'
        || target[index + 13] != b'l'
        || target[index + 14] != b'u'
        || target[index + 15] != b'g'
        || target[index + 16] != b'i'
        || target[index + 17] != b'n'
        || target[index + 18] != b's'
        || target[index + 19] != b'/'
        || target[index + 20] != b'q'
        || target[index + 21] != b'u'
        || target[index + 22] != b'i'
        || target[index + 23] != b'c'
        || target[index + 24] != b'k'
        || target[index + 25] != b'c'
        || target[index + 26] != b'r'
        || target[index + 27] != b'e'
        || target[index + 28] != b'a'
        || target[index + 29] != b't'
        || target[index + 30] != b'o'
        || target[index + 31] != b'r'
        || target[index + 32] != b'/'
        || target[index + 33] != b'd'
        || target[index + 34] != b'u'
        || target[index + 35] != b'p'
        || target[index + 36] != b'a'
        || target[index + 37] != b's'
        || target[index + 38] != b'r'
        || target[index + 39] != b'a'
        || target[index + 40] != b'l'
        || target[index + 41] != b'a'
        || target[index + 42] != b'.'
        || target[index + 43] != b't'
        || target[index + 44] != b'x'
        || target[index + 45] != b't'
    {
        return false;
    }
    index += 46;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
