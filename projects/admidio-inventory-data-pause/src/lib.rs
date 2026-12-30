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

/// Pause Admidio inventory data.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_inventory_data_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_inventory_data_php_0(target: &[u8]) -> bool {
    // Match /modules/inventory/inventory_data.php.
    let mut index = 0;
    if target.len() - index < 37
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'o'
        || target[index + 3] != b'd'
        || target[index + 4] != b'u'
        || target[index + 5] != b'l'
        || target[index + 6] != b'e'
        || target[index + 7] != b's'
        || target[index + 8] != b'/'
        || target[index + 9] != b'i'
        || target[index + 10] != b'n'
        || target[index + 11] != b'v'
        || target[index + 12] != b'e'
        || target[index + 13] != b'n'
        || target[index + 14] != b't'
        || target[index + 15] != b'o'
        || target[index + 16] != b'r'
        || target[index + 17] != b'y'
        || target[index + 18] != b'/'
        || target[index + 19] != b'i'
        || target[index + 20] != b'n'
        || target[index + 21] != b'v'
        || target[index + 22] != b'e'
        || target[index + 23] != b'n'
        || target[index + 24] != b't'
        || target[index + 25] != b'o'
        || target[index + 26] != b'r'
        || target[index + 27] != b'y'
        || target[index + 28] != b'_'
        || target[index + 29] != b'd'
        || target[index + 30] != b'a'
        || target[index + 31] != b't'
        || target[index + 32] != b'a'
        || target[index + 33] != b'.'
        || target[index + 34] != b'p'
        || target[index + 35] != b'h'
        || target[index + 36] != b'p'
    {
        return false;
    }
    index += 37;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
