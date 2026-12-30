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

/// Pause WBCE CMS file manager connector operations.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_wbce_elfinder_connector(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_wbce_elfinder_connector(target: &[u8]) -> bool {
    // Match /wbce/modules/elfinder/ef/php/connector.wbce.php.
    let mut index = 0;
    if target.len() - index < 48
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'b'
        || target[index + 3] != b'c'
        || target[index + 4] != b'e'
        || target[index + 5] != b'/'
        || target[index + 6] != b'm'
        || target[index + 7] != b'o'
        || target[index + 8] != b'd'
        || target[index + 9] != b'u'
        || target[index + 10] != b'l'
        || target[index + 11] != b'e'
        || target[index + 12] != b's'
        || target[index + 13] != b'/'
        || target[index + 14] != b'e'
        || target[index + 15] != b'l'
        || target[index + 16] != b'f'
        || target[index + 17] != b'i'
        || target[index + 18] != b'n'
        || target[index + 19] != b'd'
        || target[index + 20] != b'e'
        || target[index + 21] != b'r'
        || target[index + 22] != b'/'
        || target[index + 23] != b'e'
        || target[index + 24] != b'f'
        || target[index + 25] != b'/'
        || target[index + 26] != b'p'
        || target[index + 27] != b'h'
        || target[index + 28] != b'p'
        || target[index + 29] != b'/'
        || target[index + 30] != b'c'
        || target[index + 31] != b'o'
        || target[index + 32] != b'n'
        || target[index + 33] != b'n'
        || target[index + 34] != b'e'
        || target[index + 35] != b'c'
        || target[index + 36] != b't'
        || target[index + 37] != b'o'
        || target[index + 38] != b'r'
        || target[index + 39] != b'.'
        || target[index + 40] != b'w'
        || target[index + 41] != b'b'
        || target[index + 42] != b'c'
        || target[index + 43] != b'e'
        || target[index + 44] != b'.'
        || target[index + 45] != b'p'
        || target[index + 46] != b'h'
        || target[index + 47] != b'p'
    {
        return false;
    }
    index += 48;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
