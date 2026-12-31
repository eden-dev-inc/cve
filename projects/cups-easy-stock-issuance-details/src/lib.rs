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

/// Pause Cups Easy (Purchase & Inventory) stock issuance details.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_cups_easy_stock_issuance_details(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_cups_easy_stock_issuance_details(target: &[u8]) -> bool {
    // Match /cupseasylive/stockissuancedisplay.php.
    let mut index = 0;
    if target.len() - index < 38
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'u'
        || target[index + 3] != b'p'
        || target[index + 4] != b's'
        || target[index + 5] != b'e'
        || target[index + 6] != b'a'
        || target[index + 7] != b's'
        || target[index + 8] != b'y'
        || target[index + 9] != b'l'
        || target[index + 10] != b'i'
        || target[index + 11] != b'v'
        || target[index + 12] != b'e'
        || target[index + 13] != b'/'
        || target[index + 14] != b's'
        || target[index + 15] != b't'
        || target[index + 16] != b'o'
        || target[index + 17] != b'c'
        || target[index + 18] != b'k'
        || target[index + 19] != b'i'
        || target[index + 20] != b's'
        || target[index + 21] != b's'
        || target[index + 22] != b'u'
        || target[index + 23] != b'a'
        || target[index + 24] != b'n'
        || target[index + 25] != b'c'
        || target[index + 26] != b'e'
        || target[index + 27] != b'd'
        || target[index + 28] != b'i'
        || target[index + 29] != b's'
        || target[index + 30] != b'p'
        || target[index + 31] != b'l'
        || target[index + 32] != b'a'
        || target[index + 33] != b'y'
        || target[index + 34] != b'.'
        || target[index + 35] != b'p'
        || target[index + 36] != b'h'
        || target[index + 37] != b'p'
    {
        return false;
    }
    index += 38;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
