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

/// Pause Next Click Ventures RealtyScript user page reads and mailer submissions.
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
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if (get || head) && matches_realtyscript_users_mailer(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_realtyscript_users_mailer_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_realtyscript_users_mailer(target: &[u8]) -> bool {
    // Match /admin/users.php.
    let mut index = 0;
    if target.len() - index < 16
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'u'
        || target[index + 8] != b's'
        || target[index + 9] != b'e'
        || target[index + 10] != b'r'
        || target[index + 11] != b's'
        || target[index + 12] != b'.'
        || target[index + 13] != b'p'
        || target[index + 14] != b'h'
        || target[index + 15] != b'p'
    {
        return false;
    }
    index += 16;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_realtyscript_users_mailer_2(target: &[u8]) -> bool {
    // Match /admin/mailer.php.
    let mut index = 0;
    if target.len() - index < 17
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'm'
        || target[index + 8] != b'a'
        || target[index + 9] != b'i'
        || target[index + 10] != b'l'
        || target[index + 11] != b'e'
        || target[index + 12] != b'r'
        || target[index + 13] != b'.'
        || target[index + 14] != b'p'
        || target[index + 15] != b'h'
        || target[index + 16] != b'p'
    {
        return false;
    }
    index += 17;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
