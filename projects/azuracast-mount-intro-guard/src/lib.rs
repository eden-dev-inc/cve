//! Pause AzuraCast mount changes and intro reads (CVE-2026-151529).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match a fixed segment sequence and advance within the current path.
fn literal(path: &[u8], pos: &mut usize, text: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        if *pos >= path.len() || path[*pos] != text[i] {
            return false;
        }
        *pos += 1;
        i += 1;
    }
    true
}

/// Accept exactly one nonempty station or mount identifier.
fn identifier(path: &[u8], pos: &mut usize) -> bool {
    let start = *pos;
    while *pos < path.len() && path[*pos] != b'/' {
        *pos += 1;
    }
    *pos > start
}

/// Keep station reads and unrelated mount operations available.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let intro = match request.method()? {
        Availability::Ready(m) if m == b"PUT" => false,
        Availability::Ready(m) if m == b"GET" || m == b"HEAD" => true,
        Availability::Ready(_) => return Ok(Decision::Continue),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(t) => t,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    if end > 0 && target[end - 1] == b'/' {
        end -= 1;
    }
    let path = &target[..end];
    let mut pos = 0;
    if literal(path, &mut pos, b"/api/station/")
        && identifier(path, &mut pos)
        && literal(path, &mut pos, b"/mount/")
        && identifier(path, &mut pos)
        && (!intro || literal(path, &mut pos, b"/intro"))
        && pos == end
    {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
