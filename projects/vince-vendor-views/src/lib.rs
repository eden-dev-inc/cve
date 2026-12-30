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

/// Suspend VINCE vendor status and statement views.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if vendor_status(target) || provide_statement(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn segment_end(target: &[u8], mut index: usize) -> usize {
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    index
}

fn boundary(target: &[u8], end: usize) -> bool {
    end == target.len()
        || target[end] == b'?'
        || (target[end] == b'/' && (end + 1 == target.len() || target[end + 1] == b'?'))
}

fn vendor_status(target: &[u8]) -> bool {
    if target.len() < 27
        || target[0] != b'/'
        || target[1] != b'v'
        || target[2] != b'i'
        || target[3] != b'n'
        || target[4] != b'c'
        || target[5] != b'e'
        || target[6] != b'/'
        || target[7] != b'c'
        || target[8] != b'o'
        || target[9] != b'm'
        || target[10] != b'm'
        || target[11] != b'/'
        || target[12] != b'c'
        || target[13] != b'a'
        || target[14] != b's'
        || target[15] != b'e'
        || target[16] != b'/'
    {
        return false;
    }
    let middle = segment_end(target, 17);
    if middle == 17
        || target.len() - middle < 9
        || target[middle] != b'/'
    {
        return false;
    }
    let tail = segment_end(target, middle + 1);
    if tail == middle + 1
        || target.len() - tail < 7
        || target[tail] != b'/'
        || target[tail + 1] != b's'
        || target[tail + 2] != b't'
        || target[tail + 3] != b'a'
        || target[tail + 4] != b't'
        || target[tail + 5] != b'u'
        || target[tail + 6] != b's'
    {
        return false;
    }
    boundary(target, tail + 7)
}

fn provide_statement(target: &[u8]) -> bool {
    if target.len() < 31
        || target[0] != b'/'
        || target[1] != b'v'
        || target[2] != b'i'
        || target[3] != b'n'
        || target[4] != b'c'
        || target[5] != b'e'
        || target[6] != b'/'
        || target[7] != b'c'
        || target[8] != b'o'
        || target[9] != b'm'
        || target[10] != b'm'
        || target[11] != b'/'
        || target[12] != b'v'
        || target[13] != b'u'
        || target[14] != b'l'
        || target[15] != b'/'
    {
        return false;
    }
    let middle = segment_end(target, 16);
    if middle == 16
        || target.len() - middle < 14
        || target[middle] != b'/'
        || target[middle + 1] != b'p'
        || target[middle + 2] != b'r'
        || target[middle + 3] != b'o'
        || target[middle + 4] != b'v'
        || target[middle + 5] != b'i'
        || target[middle + 6] != b'd'
        || target[middle + 7] != b'e'
        || target[middle + 8] != b's'
        || target[middle + 9] != b't'
        || target[middle + 10] != b'm'
        || target[middle + 11] != b't'
        || target[middle + 12] != b'/'
    {
        return false;
    }
    let tail = segment_end(target, middle + 13);
    if tail == middle + 13 {
        return false;
    }
    boundary(target, tail)
}
