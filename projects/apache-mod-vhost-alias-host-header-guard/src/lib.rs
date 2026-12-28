//! Apache mod_vhost_alias Host header guard (CVE-2026-109163).
//!
//! Apply a local 64-byte limit to the Host field in HTTP/1 requests.
//! This policy can reject legitimate long names. Check the deployment
//! before enforcing it. Other fields and request content are unrelated.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{
    CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule,
};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Policy limit for the listener. Count the complete field value, including any port.
const MAX_HOST: usize = 64;

pub struct ApacheModVhostAliasHostHeaderGuard;

impl RemediationModule<Request<'_>> for ApacheModVhostAliasHostHeaderGuard {
    fn evaluate(&self, request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let count = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        if !request.message().is_complete() {
            return Ok(Decision::NeedMore);
        }
        for index in 0..count {
            let (name, value) = match request.header(index)? {
                Availability::Ready(Some(field)) => field,
                Availability::NeedMore => return Ok(Decision::NeedMore),
                Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
            };
            if name.eq_ignore_ascii_case(b"host") && value.len() > MAX_HOST {
                return Ok(Decision::Refuse);
            }
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    ApacheModVhostAliasHostHeaderGuard.evaluate(request, edits)
}
