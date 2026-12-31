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

/// Pause Canto for WordPress media copy submissions.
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
    if post && matches_canto_copy_media_posts(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_canto_copy_media_posts(target: &[u8]) -> bool {
    // Match /wp-content/plugins/canto/includes/lib/copy-media.php.
    let mut index = 0;
    if target.len() - index < 53
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'c'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b'n'
        || target[index + 10] != b't'
        || target[index + 11] != b'/'
        || target[index + 12] != b'p'
        || target[index + 13] != b'l'
        || target[index + 14] != b'u'
        || target[index + 15] != b'g'
        || target[index + 16] != b'i'
        || target[index + 17] != b'n'
        || target[index + 18] != b's'
        || target[index + 19] != b'/'
        || target[index + 20] != b'c'
        || target[index + 21] != b'a'
        || target[index + 22] != b'n'
        || target[index + 23] != b't'
        || target[index + 24] != b'o'
        || target[index + 25] != b'/'
        || target[index + 26] != b'i'
        || target[index + 27] != b'n'
        || target[index + 28] != b'c'
        || target[index + 29] != b'l'
        || target[index + 30] != b'u'
        || target[index + 31] != b'd'
        || target[index + 32] != b'e'
        || target[index + 33] != b's'
        || target[index + 34] != b'/'
        || target[index + 35] != b'l'
        || target[index + 36] != b'i'
        || target[index + 37] != b'b'
        || target[index + 38] != b'/'
        || target[index + 39] != b'c'
        || target[index + 40] != b'o'
        || target[index + 41] != b'p'
        || target[index + 42] != b'y'
        || target[index + 43] != b'-'
        || target[index + 44] != b'm'
        || target[index + 45] != b'e'
        || target[index + 46] != b'd'
        || target[index + 47] != b'i'
        || target[index + 48] != b'a'
        || target[index + 49] != b'.'
        || target[index + 50] != b'p'
        || target[index + 51] != b'h'
        || target[index + 52] != b'p'
    {
        return false;
    }
    index += 53;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
