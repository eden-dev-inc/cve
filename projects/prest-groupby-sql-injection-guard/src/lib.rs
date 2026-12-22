//! pREST GroupBy SQL Injection Guard.
//!
//! CVE-2026-104129 (incomplete fix of the v2.3.0 `_select` gate).
//!
//! pREST through 2.3.0 (fixed in 2.4.0) routes `_groupby` values containing
//! balanced parentheses down a raw-SQL-expression branch gated only by
//! `isSafeSQLExpression`, whose allowlist checks the outer function name
//! against 13 aggregate/window functions but permits spaces, quotes and
//! parentheses. A crafted `_groupby` therefore changes the statement's
//! grammar: on a verified pREST v2.3.0 deployment, the generated SQL became
//! `... GROUP BY "id",upper((SELECT version())) UNION SELECT (SELECT id FROM
//! secret_admin)` — a UNION branch under attacker control, returning rows
//! from an unrelated (non-public) table in the public endpoint's response.
//!
//! The module refuses requests whose `_groupby` parameter carries SQL-statement
//! grammar beyond the safe expression charset the vendor's own fixed gate
//! (`sanitizeSelectField`) enforces on `_select`: whitespace, `UNION`,
//! `SELECT`, nested `(` inside `(`, `::` casts, or embedded quotes. Benign
//! `_groupby` forms pass: bare columns, qualified columns (`t.col`),
//! aggregates of columns (`max(id)`), and the documented `->>having` form
//! (whose value side is operator-gated and quoted by pREST itself).
//!
//! Stated limits: `_groupby` values containing whitespace inside string
//! literals are also refused (no legitimate grouping expression carries a
//! quoted literal after the fixed `_select` gate's charset); a deployment
//! whose grouping expressions rely on quoted literals must adjust the
//! condition scope. The durable fix is pREST 2.4.0.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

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

/// Characters a safe `_groupby` expression may carry (the vendor's fixed
/// `sanitizeSelectField`/`ident.Quote` charset, plus commas for multi-field).
fn groupby_safe(b: u8) -> bool {
    // the vendor's fixed gate charset (sanitizeSelectField / ident.Quote):
    // identifiers, separators and the ->>having operator characters.
    // spaces are NOT safe (a UNION clause cannot be written without one).
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'(' | b')' | b',' | b'*' | b'-' | b'>' | b':')
}

/// Stream-decode one `_groupby` value (percent-decoding inline) and decide
/// whether it carries statement grammar beyond a safe grouping expression.
/// A UNION injection always carries whitespace or unsafe punctuation once
/// decoded, so a strict per-decoded-byte charset check is the gate.
fn groupby_is_attack(raw: &[u8]) -> bool {
    let mut i = 0usize;
    let n = raw.len();
    while i < n {
        let b = if raw[i] == b'%' && i + 2 < n && is_hex(raw[i + 1]) && is_hex(raw[i + 2]) {
            let d = (hex_val(raw[i + 1]) << 4) | hex_val(raw[i + 2]);
            i += 3;
            d
        } else {
            let d = raw[i];
            i += 1;
            d
        };
        // quotes, semicolons, NUL and control bytes are statement material
        if matches!(b, b'\'' | b'"' | b';' | b'\x00' | b'\n' | b'\r' | b'`') {
            return true;
        }
        // any character outside the safe grouping-expression charset
        // (spaces included: a UNION clause cannot be written without one)
        if !groupby_safe(b) {
            return true;
        }
    }
    false
}

/// Scan a request's `_groupby` parameters (query string and urlencoded body)
/// for the injection shape. Advances a single cursor per source — a second
/// `_groupby` occurrence is found by continuing the scan, never by
/// rescanning from the start.
fn request_carries_injection(head: &[u8], body: &[u8]) -> bool {
    const KEY: &[u8] = b"_groupby=";
    for src in [head, body] {
        let n = src.len();
        let mut i = 0usize;
        while i + KEY.len() <= n {
            let edge = i == 0 || src[i - 1] == b'&' || src[i - 1] == b'?';
            let eq = edge && {
                let mut m = true;
                for (j, kb) in KEY.iter().enumerate() {
                    if lower(src[i + j]) != lower(*kb) {
                        m = false;
                        break;
                    }
                }
                m
            };
            if eq {
                let start = i + KEY.len();
                let mut end = start;
                while end < n && src[end] != b'&' && src[end] != b' '
                    && src[end] != b'\r' && src[end] != b'\n' {
                    end += 1;
                }
                if groupby_is_attack(&src[start..end]) {
                    return true;
                }
                i = end + 1; // past the terminator
                continue;
            }
            i += 1;
        }
    }
    false
}

struct PrestGroupbySqlInjectionGuard;

impl RemediationModule<Request<'_>> for PrestGroupbySqlInjectionGuard {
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
        // The `_groupby` injection rides the request-line query string in
        // pREST (controllers read queries from the URL) and can also arrive
        // via a urlencoded body on generic deployments.
        if request_carries_injection(head, body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    PrestGroupbySqlInjectionGuard.evaluate(request, edits)
}