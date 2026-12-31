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

/// Pause SourceCodester Free and Open Source Inventory Management System sales return data requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_sourcecodester_inventory_sales_return_data(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_sourcecodester_inventory_sales_return_data(target: &[u8]) -> bool {
    // Match /app/ajax/sell_return_data.php.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'p'
        || target[index + 4] != b'/'
        || target[index + 5] != b'a'
        || target[index + 6] != b'j'
        || target[index + 7] != b'a'
        || target[index + 8] != b'x'
        || target[index + 9] != b'/'
        || target[index + 10] != b's'
        || target[index + 11] != b'e'
        || target[index + 12] != b'l'
        || target[index + 13] != b'l'
        || target[index + 14] != b'_'
        || target[index + 15] != b'r'
        || target[index + 16] != b'e'
        || target[index + 17] != b't'
        || target[index + 18] != b'u'
        || target[index + 19] != b'r'
        || target[index + 20] != b'n'
        || target[index + 21] != b'_'
        || target[index + 22] != b'd'
        || target[index + 23] != b'a'
        || target[index + 24] != b't'
        || target[index + 25] != b'a'
        || target[index + 26] != b'.'
        || target[index + 27] != b'p'
        || target[index + 28] != b'h'
        || target[index + 29] != b'p'
    {
        return false;
    }
    index += 30;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
