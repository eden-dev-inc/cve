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

/// Pause code-projects Point of Sales and Inventory Management System checkout processing.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_pos_inventory_checkout_page(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_pos_inventory_checkout_page(target: &[u8]) -> bool {
    // Match /main/checkout.php.
    let mut index = 0;
    if target.len() - index < 18
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'a'
        || target[index + 3] != b'i'
        || target[index + 4] != b'n'
        || target[index + 5] != b'/'
        || target[index + 6] != b'c'
        || target[index + 7] != b'h'
        || target[index + 8] != b'e'
        || target[index + 9] != b'c'
        || target[index + 10] != b'k'
        || target[index + 11] != b'o'
        || target[index + 12] != b'u'
        || target[index + 13] != b't'
        || target[index + 14] != b'.'
        || target[index + 15] != b'p'
        || target[index + 16] != b'h'
        || target[index + 17] != b'p'
    {
        return false;
    }
    index += 18;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
