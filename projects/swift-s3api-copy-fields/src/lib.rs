//! Reserve native Swift copy fields on S3API (CVE-2026-71192).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// No per-request memory survives an evaluation.
pub const STATE_BYTES: u32 = 0;
/// Incomplete heads wait for the SDK's parsed fields.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the standard HTTP/1 head is needed.
pub const REQUIRED_INPUTS: u64 = 0;


/// Inspect all client fields before any trusted gateway additions.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.method()? {
        Availability::Ready(b"PUT") => (),
        Availability::Ready(_) => return Ok(Decision::Continue),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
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
        if name.eq_ignore_ascii_case(b"X-Copy-From")
            || name.eq_ignore_ascii_case(b"X-Copy-From-Account")
        {
            return Ok(Decision::Refuse);
        }
    }
    Ok(Decision::Continue)
}
