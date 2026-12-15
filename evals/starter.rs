use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// The exercise permits no persistent request state.
pub const STATE_BYTES: u32 = 0;
/// The host accepts observation, refusal and waiting for more input.
pub const DECISIONS: u64 = CONTINUE | NEED_MORE | REFUSE;
/// No optional inputs are required.
pub const REQUIRED_INPUTS: u64 = 0;

/// Replace the neutral baseline with the scoped policy in the brief.
pub fn evaluate(_request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    Ok(Decision::Continue)
}
