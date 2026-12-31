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

/// Pause Cups Easy (Purchase & Inventory) unit of measurement creation.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_cups_easy_unit_of_measurement_creation(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_cups_easy_unit_of_measurement_creation(target: &[u8]) -> bool {
    // Match /cupseasylive/unitofmeasurementcreate.php.
    let mut index = 0;
    if target.len() - index < 41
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
        || target[index + 14] != b'u'
        || target[index + 15] != b'n'
        || target[index + 16] != b'i'
        || target[index + 17] != b't'
        || target[index + 18] != b'o'
        || target[index + 19] != b'f'
        || target[index + 20] != b'm'
        || target[index + 21] != b'e'
        || target[index + 22] != b'a'
        || target[index + 23] != b's'
        || target[index + 24] != b'u'
        || target[index + 25] != b'r'
        || target[index + 26] != b'e'
        || target[index + 27] != b'm'
        || target[index + 28] != b'e'
        || target[index + 29] != b'n'
        || target[index + 30] != b't'
        || target[index + 31] != b'c'
        || target[index + 32] != b'r'
        || target[index + 33] != b'e'
        || target[index + 34] != b'a'
        || target[index + 35] != b't'
        || target[index + 36] != b'e'
        || target[index + 37] != b'.'
        || target[index + 38] != b'p'
        || target[index + 39] != b'h'
        || target[index + 40] != b'p'
    {
        return false;
    }
    index += 41;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
