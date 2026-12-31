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

/// Pause Lightxun IPTV Gateway template upload page access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_lightxun_iptv_template_upload(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_lightxun_iptv_template_upload(target: &[u8]) -> bool {
    // Match /ZHGXTV/index.php/admin/index/web_upload_template.html.
    let mut index = 0;
    if target.len() - index < 54
        || target[index] != b'/'
        || target[index + 1] != b'Z'
        || target[index + 2] != b'H'
        || target[index + 3] != b'G'
        || target[index + 4] != b'X'
        || target[index + 5] != b'T'
        || target[index + 6] != b'V'
        || target[index + 7] != b'/'
        || target[index + 8] != b'i'
        || target[index + 9] != b'n'
        || target[index + 10] != b'd'
        || target[index + 11] != b'e'
        || target[index + 12] != b'x'
        || target[index + 13] != b'.'
        || target[index + 14] != b'p'
        || target[index + 15] != b'h'
        || target[index + 16] != b'p'
        || target[index + 17] != b'/'
        || target[index + 18] != b'a'
        || target[index + 19] != b'd'
        || target[index + 20] != b'm'
        || target[index + 21] != b'i'
        || target[index + 22] != b'n'
        || target[index + 23] != b'/'
        || target[index + 24] != b'i'
        || target[index + 25] != b'n'
        || target[index + 26] != b'd'
        || target[index + 27] != b'e'
        || target[index + 28] != b'x'
        || target[index + 29] != b'/'
        || target[index + 30] != b'w'
        || target[index + 31] != b'e'
        || target[index + 32] != b'b'
        || target[index + 33] != b'_'
        || target[index + 34] != b'u'
        || target[index + 35] != b'p'
        || target[index + 36] != b'l'
        || target[index + 37] != b'o'
        || target[index + 38] != b'a'
        || target[index + 39] != b'd'
        || target[index + 40] != b'_'
        || target[index + 41] != b't'
        || target[index + 42] != b'e'
        || target[index + 43] != b'm'
        || target[index + 44] != b'p'
        || target[index + 45] != b'l'
        || target[index + 46] != b'a'
        || target[index + 47] != b't'
        || target[index + 48] != b'e'
        || target[index + 49] != b'.'
        || target[index + 50] != b'h'
        || target[index + 51] != b't'
        || target[index + 52] != b'm'
        || target[index + 53] != b'l'
    {
        return false;
    }
    index += 54;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
