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

/// Pause JoomlaUX JUX Real Estate sidebar property listings.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_jux_real_estate_sidebar_listings(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_jux_real_estate_sidebar_listings(target: &[u8]) -> bool {
    // Match /extensions/realestate/index.php/properties/list/list-with-sidebar/realties.
    let mut index = 0;
    if target.len() - index < 75
        || target[index] != b'/'
        || target[index + 1] != b'e'
        || target[index + 2] != b'x'
        || target[index + 3] != b't'
        || target[index + 4] != b'e'
        || target[index + 5] != b'n'
        || target[index + 6] != b's'
        || target[index + 7] != b'i'
        || target[index + 8] != b'o'
        || target[index + 9] != b'n'
        || target[index + 10] != b's'
        || target[index + 11] != b'/'
        || target[index + 12] != b'r'
        || target[index + 13] != b'e'
        || target[index + 14] != b'a'
        || target[index + 15] != b'l'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
        || target[index + 18] != b't'
        || target[index + 19] != b'a'
        || target[index + 20] != b't'
        || target[index + 21] != b'e'
        || target[index + 22] != b'/'
        || target[index + 23] != b'i'
        || target[index + 24] != b'n'
        || target[index + 25] != b'd'
        || target[index + 26] != b'e'
        || target[index + 27] != b'x'
        || target[index + 28] != b'.'
        || target[index + 29] != b'p'
        || target[index + 30] != b'h'
        || target[index + 31] != b'p'
        || target[index + 32] != b'/'
        || target[index + 33] != b'p'
        || target[index + 34] != b'r'
        || target[index + 35] != b'o'
        || target[index + 36] != b'p'
        || target[index + 37] != b'e'
        || target[index + 38] != b'r'
        || target[index + 39] != b't'
        || target[index + 40] != b'i'
        || target[index + 41] != b'e'
        || target[index + 42] != b's'
        || target[index + 43] != b'/'
        || target[index + 44] != b'l'
        || target[index + 45] != b'i'
        || target[index + 46] != b's'
        || target[index + 47] != b't'
        || target[index + 48] != b'/'
        || target[index + 49] != b'l'
        || target[index + 50] != b'i'
        || target[index + 51] != b's'
        || target[index + 52] != b't'
        || target[index + 53] != b'-'
        || target[index + 54] != b'w'
        || target[index + 55] != b'i'
        || target[index + 56] != b't'
        || target[index + 57] != b'h'
        || target[index + 58] != b'-'
        || target[index + 59] != b's'
        || target[index + 60] != b'i'
        || target[index + 61] != b'd'
        || target[index + 62] != b'e'
        || target[index + 63] != b'b'
        || target[index + 64] != b'a'
        || target[index + 65] != b'r'
        || target[index + 66] != b'/'
        || target[index + 67] != b'r'
        || target[index + 68] != b'e'
        || target[index + 69] != b'a'
        || target[index + 70] != b'l'
        || target[index + 71] != b't'
        || target[index + 72] != b'i'
        || target[index + 73] != b'e'
        || target[index + 74] != b's'
    {
        return false;
    }
    index += 75;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
