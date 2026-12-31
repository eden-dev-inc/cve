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

/// Pause Modula gallery settings.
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
    let get = method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if (get || head) && matches_modula_gallery_0(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_settings_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_modula_gallery_0(target: &[u8]) -> bool {
    // Match /wp-json/wp/v2/modula-gallery/{gallery}.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'w'
        || target[index + 10] != b'p'
        || target[index + 11] != b'/'
        || target[index + 12] != b'v'
        || target[index + 13] != b'2'
        || target[index + 14] != b'/'
        || target[index + 15] != b'm'
        || target[index + 16] != b'o'
        || target[index + 17] != b'd'
        || target[index + 18] != b'u'
        || target[index + 19] != b'l'
        || target[index + 20] != b'a'
        || target[index + 21] != b'-'
        || target[index + 22] != b'g'
        || target[index + 23] != b'a'
        || target[index + 24] != b'l'
        || target[index + 25] != b'l'
        || target[index + 26] != b'e'
        || target[index + 27] != b'r'
        || target[index + 28] != b'y'
        || target[index + 29] != b'/'
    {
        return false;
    }
    index += 30;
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

fn matches_settings_1(target: &[u8]) -> bool {
    // Match /wp-json/modula/v2/gallery/{gallery}/settings.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'm'
        || target[index + 10] != b'o'
        || target[index + 11] != b'd'
        || target[index + 12] != b'u'
        || target[index + 13] != b'l'
        || target[index + 14] != b'a'
        || target[index + 15] != b'/'
        || target[index + 16] != b'v'
        || target[index + 17] != b'2'
        || target[index + 18] != b'/'
        || target[index + 19] != b'g'
        || target[index + 20] != b'a'
        || target[index + 21] != b'l'
        || target[index + 22] != b'l'
        || target[index + 23] != b'e'
        || target[index + 24] != b'r'
        || target[index + 25] != b'y'
        || target[index + 26] != b'/'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'e'
        || target[index + 3] != b't'
        || target[index + 4] != b't'
        || target[index + 5] != b'i'
        || target[index + 6] != b'n'
        || target[index + 7] != b'g'
        || target[index + 8] != b's'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
