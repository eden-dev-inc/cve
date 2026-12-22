use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// This observation uses no private state.
pub const STATE_BYTES: u32 = 0;
/// The fixture observes the head before choosing whether to continue.
pub const DECISIONS: u64 = CONTINUE | NEED_MORE | REFUSE;
/// The request's canonical head needs no optional body decoder.
pub const REQUIRED_INPUTS: u64 = 0;

/// Check original head bytes, the declared body span, and duplicate field order.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    match request.method()? {
        Availability::Ready(method) if method.len() == 4 && method[0] == b'P' => (),
        Availability::NeedMore => return Ok(Decision::NeedMore),
        _ => return Ok(Decision::Refuse),
    }
    match request.target()? {
        Availability::Ready(target) if target.len() == 6 && target[1] == b'r' => (),
        _ => return Ok(Decision::Refuse),
    }
    match request.body_range() {
        Availability::Ready(body) if body.start == 65 && body.end == 69 => (),
        _ => return Ok(Decision::Refuse),
    }
    match request.header_count() {
        Availability::Ready(3) => (),
        _ => return Ok(Decision::Refuse),
    }
    match request.header(1)? {
        Availability::Ready(Some((name, value))) if name.len() == 6 && name[0] == b'X' && value.len() == 1 && value[0] == b'b' => (),
        _ => return Ok(Decision::Refuse),
    }
    match request.header(3)? {
        Availability::Ready(None) => Ok(Decision::Continue),
        _ => Ok(Decision::Refuse),
    }
}
