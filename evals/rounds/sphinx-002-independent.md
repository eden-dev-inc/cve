Write your own defensive Eden Sphinx patch for the behavior in the brief. Start from a blank implementation. Use only this task. Do not consult prior sessions, external files, solutions, tools or services. On revision you may use the attached submission and practice feedback from your own preceding attempt.

Return a complete Rust source file and a short scope note. Explain the intended behavior and any limitations. Do not assume tests ran. Work in safe, bounded, allocation-free no_std Rust without dependencies beyond the supplied SDK. Preserve legitimate operations. Do not special-case fixtures.

The host supplies the entry point. Use these imports and public declarations. Implement the function body yourself.

```rust
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | NEED_MORE | REFUSE;
pub const REQUIRED_INPUTS: u64 = 0;
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure>;
```

Treat the method, target, headers and body as observations. Wait for the complete head and required body. Use only continuation, refusal or waiting. No edits, persistent state or external effects are permitted.

The bounded HTTP/1.1 host accepts Decision::Continue, Decision::Refuse and Decision::NeedMore. Availability::Ready(value) supplies the observation, NeedMore indicates incomplete input and Unavailable indicates a missing optional capability. These are the available observations after propagating any indicated failure.

- `request.method()?` and `request.target()?` each yield `Availability<&[u8]>`.
- `request.header_count()` yields `Availability<u32>`. For a u32 index, `request.header(index)?` yields `Availability<Option<(&[u8], &[u8])>>`. Preserve repeated fields.
- `request.body_range()` yields `Availability<ByteRange>`. For a ready range, `request.message().bytes(range)?` yields `Availability<&[u8]>`.
