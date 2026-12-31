// SPDX-License-Identifier: MIT
//! Reserve OOPSpam client address metadata (CVE-2025-12094).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// The decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for a complete head before allowing or declining a request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The policy requires only the decoded HTTP/1 head.
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare the complete field name with ASCII case folding.
fn exact_name(name: &[u8], field: &[u8]) -> bool {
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

/// Match only the externally reserved names.
fn reserved(name: &[u8]) -> bool {
    exact_name(name, b"cf-connecting-ip")
        || exact_name(name, b"x-forwarded-for")
}

/// Refuse the external field before forwarding to the application.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(value) => value,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut i = 0;
    while i < count {
        match request.header(i)? {
            Availability::Ready(Some((name, _))) => {
                if reserved(name) {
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
