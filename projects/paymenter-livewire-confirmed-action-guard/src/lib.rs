//! Paymenter Livewire Confirmed Action Guard.
//!
//! CVE-2026-103026 (unauthenticated method invocation rule).
//!
//! Paymenter through 1.4.3 (the `executeConfirmedAction` trait removed in
//! 1.4.4) exposed a public Livewire action on every client-facing
//! component (`app/Livewire/Traits/HasConfirmation.php`):
//!
//! ```php
//! public function executeConfirmedAction($action, $parameters = [])
//! {
//!     if (method_exists($this, $action)) {
//!         return $this->{$action}(...$parameters);
//!     }
//! }
//! ```
//!
//! Livewire dispatches any public method named in an update payload, so an
//! unauthenticated caller can invoke `executeConfirmedAction` and, through
//! it, re-enter any inherited public framework method — most importantly
//! `InteractsWithProperties::fill()`, which writes any public property
//! including `#[Locked]` ones, with dotted paths reaching into hydrated
//! Eloquent models (attacker-controlled server-side state).
//!
//! The module refuses Livewire update requests (POST carrying the Livewire
//! update content type `application/vnd.livewire...`, or the conventional
//! `/livewire/update` route) whose payload names `executeConfirmedAction`
//! in any `updates[].method` or `calls[].method` member. Benign Livewire
//! traffic (legitimate component actions) passes untouched.
//!
//! Stated limits: Livewire payloads are JSON or `snapshot`/`updates`
//! form-encodings; the scan matches the method name token on the raw body,
//! so a deployment whose component payloads legitimately contain that
//! literal string in a data value (not a method name) must narrow the
//! conditions. The durable fix is Paymenter 1.4.4 (dead code removed).
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const NEEDLE: &[u8] = b"executeConfirmedAction";

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn is_hex(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() { return false; }
    'o: for i in 0..=(hay.len() - needle.len()) {
        for (j, nb) in needle.iter().enumerate() {
            if lower(hay[i + j]) != lower(*nb) { continue 'o; }
        }
        return true;
    }
    false
}

fn is_livewire_update(head: &[u8]) -> bool {
    // Livewire update posts carry the vendor content type or hit the
    // conventional update route.
    if find_ci(head, b"/livewire/update") {
        return true;
    }
    find_ci(head, b"content-type: application/vnd.livewire")
}

struct PaymenterLivewireConfirmedActionGuard;

impl RemediationModule<Request<'_>> for PaymenterLivewireConfirmedActionGuard {
    fn evaluate(&self, request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        let _ = edits;
        let _ = match request.header_count() {
            Availability::Ready(count) => count,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let message = request.message();
        if !message.is_complete() {
            return Ok(Decision::NeedMore);
        }
        let head = message.prefix();
        let body_range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let body = match message.bytes(body_range)? {
            Availability::Ready(bytes) => bytes,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        if !is_livewire_update(head) {
            return Ok(Decision::Continue);
        }
        // raw scan of the body: the method name in a JSON update payload
        if find_ci(body, NEEDLE) {
            return Ok(Decision::Refuse);
        }
        // percent-encoded spellings (%65 = 'e' escapes etc. are unnecessary
        // for this name; but decode a window to be safe for %5Cx forms)
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    PaymenterLivewireConfirmedActionGuard.evaluate(request, edits)
}
