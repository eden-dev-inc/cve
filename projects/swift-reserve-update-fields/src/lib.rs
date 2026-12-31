//! Reserve OpenStack Swift internal update fields (CVE-2026-50221).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match a complete HTTP field name, ignoring ASCII case.
fn same(name: &[u8], field: &[u8]) -> bool {
    if name.len() != field.len() {
        return false;
    }
    let mut i = 0;
    while i < field.len() {
        if name[i].to_ascii_lowercase() != field[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Check external fields before the trusted proxy assigns them.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut i = 0;
    while i < count {
        match request.header(i)? {
            Availability::Ready(Some((name, _))) => {
                if same(name, b"x-container-host")
                    || same(name, b"x-container-device")
                    || same(name, b"x-delete-at-host")
                    || same(name, b"x-delete-at-device")
                {
                    return Ok(Decision::Refuse);
                }
            }
            Availability::NeedMore => return Ok(Decision::NeedMore),
            _ => return Ok(Decision::Refuse),
        }
        i += 1;
    }
    Ok(Decision::Continue)
}
