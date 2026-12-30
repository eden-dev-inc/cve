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

/// Pause Mail Mint campaign creation and reads.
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
    let get = method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if post && matches_mail_mint_campaign_recipients(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_mail_mint_campaign_recipients_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_mail_mint_campaign_recipients(target: &[u8]) -> bool {
    // Match /mrm/v1/campaigns.
    let mut index = 0;
    if target.len() - index < 17
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'r'
        || target[index + 3] != b'm'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'c'
        || target[index + 9] != b'a'
        || target[index + 10] != b'm'
        || target[index + 11] != b'p'
        || target[index + 12] != b'a'
        || target[index + 13] != b'i'
        || target[index + 14] != b'g'
        || target[index + 15] != b'n'
        || target[index + 16] != b's'
    {
        return false;
    }
    index += 17;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_mail_mint_campaign_recipients_2(target: &[u8]) -> bool {
    // Match /mrm/v1/campaigns/{campaign}.
    let mut index = 0;
    if target.len() - index < 18
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'r'
        || target[index + 3] != b'm'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'c'
        || target[index + 9] != b'a'
        || target[index + 10] != b'm'
        || target[index + 11] != b'p'
        || target[index + 12] != b'a'
        || target[index + 13] != b'i'
        || target[index + 14] != b'g'
        || target[index + 15] != b'n'
        || target[index + 16] != b's'
        || target[index + 17] != b'/'
    {
        return false;
    }
    index += 18;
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
