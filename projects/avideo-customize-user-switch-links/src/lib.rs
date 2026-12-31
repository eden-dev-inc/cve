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

/// Pause AVideo user switch links.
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
    let get = method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if (get || head) && matches_swapuser_json_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_swapuser_json_php_0(target: &[u8]) -> bool {
    // Match /plugin/CustomizeUser/swapUser.json.php.
    let mut index = 0;
    if target.len() - index < 39
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'l'
        || target[index + 3] != b'u'
        || target[index + 4] != b'g'
        || target[index + 5] != b'i'
        || target[index + 6] != b'n'
        || target[index + 7] != b'/'
        || target[index + 8] != b'C'
        || target[index + 9] != b'u'
        || target[index + 10] != b's'
        || target[index + 11] != b't'
        || target[index + 12] != b'o'
        || target[index + 13] != b'm'
        || target[index + 14] != b'i'
        || target[index + 15] != b'z'
        || target[index + 16] != b'e'
        || target[index + 17] != b'U'
        || target[index + 18] != b's'
        || target[index + 19] != b'e'
        || target[index + 20] != b'r'
        || target[index + 21] != b'/'
        || target[index + 22] != b's'
        || target[index + 23] != b'w'
        || target[index + 24] != b'a'
        || target[index + 25] != b'p'
        || target[index + 26] != b'U'
        || target[index + 27] != b's'
        || target[index + 28] != b'e'
        || target[index + 29] != b'r'
        || target[index + 30] != b'.'
        || target[index + 31] != b'j'
        || target[index + 32] != b's'
        || target[index + 33] != b'o'
        || target[index + 34] != b'n'
        || target[index + 35] != b'.'
        || target[index + 36] != b'p'
        || target[index + 37] != b'h'
        || target[index + 38] != b'p'
    {
        return false;
    }
    index += 39;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
