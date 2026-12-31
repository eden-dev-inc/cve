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

/// Pause SeoToaster Ecommerce CSS and JavaScript theme submissions.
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
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if post && matches_seotoaster_theme_edit_posts(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_seotoaster_theme_edit_posts_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_seotoaster_theme_edit_posts(target: &[u8]) -> bool {
    // Match /backend/backend_theme/editcss.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'b'
        || target[index + 2] != b'a'
        || target[index + 3] != b'c'
        || target[index + 4] != b'k'
        || target[index + 5] != b'e'
        || target[index + 6] != b'n'
        || target[index + 7] != b'd'
        || target[index + 8] != b'/'
        || target[index + 9] != b'b'
        || target[index + 10] != b'a'
        || target[index + 11] != b'c'
        || target[index + 12] != b'k'
        || target[index + 13] != b'e'
        || target[index + 14] != b'n'
        || target[index + 15] != b'd'
        || target[index + 16] != b'_'
        || target[index + 17] != b't'
        || target[index + 18] != b'h'
        || target[index + 19] != b'e'
        || target[index + 20] != b'm'
        || target[index + 21] != b'e'
        || target[index + 22] != b'/'
        || target[index + 23] != b'e'
        || target[index + 24] != b'd'
        || target[index + 25] != b'i'
        || target[index + 26] != b't'
        || target[index + 27] != b'c'
        || target[index + 28] != b's'
        || target[index + 29] != b's'
    {
        return false;
    }
    index += 30;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_seotoaster_theme_edit_posts_2(target: &[u8]) -> bool {
    // Match /backend/backend_theme/editjs.
    let mut index = 0;
    if target.len() - index < 29
        || target[index] != b'/'
        || target[index + 1] != b'b'
        || target[index + 2] != b'a'
        || target[index + 3] != b'c'
        || target[index + 4] != b'k'
        || target[index + 5] != b'e'
        || target[index + 6] != b'n'
        || target[index + 7] != b'd'
        || target[index + 8] != b'/'
        || target[index + 9] != b'b'
        || target[index + 10] != b'a'
        || target[index + 11] != b'c'
        || target[index + 12] != b'k'
        || target[index + 13] != b'e'
        || target[index + 14] != b'n'
        || target[index + 15] != b'd'
        || target[index + 16] != b'_'
        || target[index + 17] != b't'
        || target[index + 18] != b'h'
        || target[index + 19] != b'e'
        || target[index + 20] != b'm'
        || target[index + 21] != b'e'
        || target[index + 22] != b'/'
        || target[index + 23] != b'e'
        || target[index + 24] != b'd'
        || target[index + 25] != b'i'
        || target[index + 26] != b't'
        || target[index + 27] != b'j'
        || target[index + 28] != b's'
    {
        return false;
    }
    index += 29;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
