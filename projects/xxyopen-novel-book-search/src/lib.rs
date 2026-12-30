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

/// Pause xxyopen Novel book searches.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_xxyopen_novel_book_search(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_xxyopen_novel_book_search(target: &[u8]) -> bool {
    // Match /api/front/search/books.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'f'
        || target[index + 6] != b'r'
        || target[index + 7] != b'o'
        || target[index + 8] != b'n'
        || target[index + 9] != b't'
        || target[index + 10] != b'/'
        || target[index + 11] != b's'
        || target[index + 12] != b'e'
        || target[index + 13] != b'a'
        || target[index + 14] != b'r'
        || target[index + 15] != b'c'
        || target[index + 16] != b'h'
        || target[index + 17] != b'/'
        || target[index + 18] != b'b'
        || target[index + 19] != b'o'
        || target[index + 20] != b'o'
        || target[index + 21] != b'k'
        || target[index + 22] != b's'
    {
        return false;
    }
    index += 23;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
