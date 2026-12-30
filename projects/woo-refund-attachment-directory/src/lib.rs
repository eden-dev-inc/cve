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

/// Pause Return Refund and Exchange for WooCommerce direct return attachment access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_woo_refund_attachment_directory(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_woo_refund_attachment_directory(target: &[u8]) -> bool {
    // Match /wp-content/attachment.
    let mut index = 0;
    if target.len() - index < 22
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
        || target[index + 12] != b'a'
        || target[index + 13] != b't'
        || target[index + 14] != b't'
        || target[index + 15] != b'a'
        || target[index + 16] != b'c'
        || target[index + 17] != b'h'
        || target[index + 18] != b'm'
        || target[index + 19] != b'e'
        || target[index + 20] != b'n'
        || target[index + 21] != b't'
    {
        return false;
    }
    index += 22;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}
