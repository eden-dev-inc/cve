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

/// Pause Hydra Booking reservation detail requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_hydra_booking_reservation_details(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_hydra_booking_reservation_details(target: &[u8]) -> bool {
    // Match /wp-json/hydra-booking/v1/booking/details/{booking}.
    let mut index = 0;
    if target.len() - index < 42
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'h'
        || target[index + 10] != b'y'
        || target[index + 11] != b'd'
        || target[index + 12] != b'r'
        || target[index + 13] != b'a'
        || target[index + 14] != b'-'
        || target[index + 15] != b'b'
        || target[index + 16] != b'o'
        || target[index + 17] != b'o'
        || target[index + 18] != b'k'
        || target[index + 19] != b'i'
        || target[index + 20] != b'n'
        || target[index + 21] != b'g'
        || target[index + 22] != b'/'
        || target[index + 23] != b'v'
        || target[index + 24] != b'1'
        || target[index + 25] != b'/'
        || target[index + 26] != b'b'
        || target[index + 27] != b'o'
        || target[index + 28] != b'o'
        || target[index + 29] != b'k'
        || target[index + 30] != b'i'
        || target[index + 31] != b'n'
        || target[index + 32] != b'g'
        || target[index + 33] != b'/'
        || target[index + 34] != b'd'
        || target[index + 35] != b'e'
        || target[index + 36] != b't'
        || target[index + 37] != b'a'
        || target[index + 38] != b'i'
        || target[index + 39] != b'l'
        || target[index + 40] != b's'
        || target[index + 41] != b'/'
    {
        return false;
    }
    index += 42;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
