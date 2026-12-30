//! Reserve target context headers on the OpenStack Mistral edge (CVE-2026-144709).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare the entire reserved prefix, allowing any case in the field name.
fn reserved(name: &[u8]) -> bool {
    let prefix = b"x-target-";
    if name.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if name[i].to_ascii_lowercase() != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Reject inbound target context fields before trusted proxy processing.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    for index in 0..count {
        let (name, _) = match request.header(index)? {
            Availability::Ready(Some(field)) => field,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
        };

        if reserved(name) {
            return Ok(Decision::Refuse);
        }
    }
    Ok(Decision::Continue)
}
