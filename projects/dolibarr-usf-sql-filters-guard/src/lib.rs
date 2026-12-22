//! Dolibarr USF SQL Filters Guard.
//!
//! CVE-2026-133476 (universal-search-criteria bypass rule).
//!
//! Dolibarr through 24.0.2 (fixed in 24.0.3) feeds the caller-supplied
//! `sqlfilters` parameter of its REST API list endpoints
//! (`/api/index.php/...`, e.g. `users`, `thirdparties`, `products`) into
//! `forgeSQLFromUniversalSearchCriteria()` (`htdocs/core/lib/
//! functions.lib.php`), whose criteria callback `dolForgeSQLCriteriaCallback`
//! builds SQL WHERE fragments from `(operand:operator:value)` criteria.
//! Two published bypasses of the 24.0.2 field gate:
//!
//! - **Multi-dot operands.** The callback strips only one alias prefix
//!   (`preg_replace('/^[a-z0-9_]+\\./i')`) before checking the field against
//!   the forbidden list, so an operand with two or more dots
//!   (`dbprefix.table.field`) skips the forbidden-field check entirely —
//!   the 24.0.3 fix neutralizes any operand with `substr_count('.') > 1`.
//! - **`pass_temp`.** The always-forbidden list in 24.0.2 (`pass`,
//!   `pass_crypted`, `api_key`) omits `pass_temp`, the password-reset hash,
//!   so an authenticated caller can probe it with sequential `like:`
//!   comparisons — the vendor's account-takeover path; 24.0.3 adds it.
//!
//! The module refuses requests on the API route family whose `sqlfilters`
//! parameter carries either bypass shape after percent-decoding: any
//! criteria whose operand has more than one dot, or whose final component
//! names one of the vendor's forbidden fields (the fixed 24.0.3 list,
//! including the fields 24.0.2 already neutralized — stated as a design
//! decision: a filter naming a password or key field is never legitimate).
//! Benign filters (bare or single-alias-prefixed ordinary fields) pass.
//!
//! Stated limits: the scan enforces the operand grammar only; values and
//! operators are left to the product's own escaping (the 24.0.2 value
//! paths quote/escape values). A deployment whose filters use operand
//! spellings outside `[A-Za-z0-9_.]` must adjust the condition scope. The
//! durable fix is Dolibarr 24.0.3.
//!
//! no_std; no allocator, storage, background work or state.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE, RemediationModule};
use eden_gateway_remediation::native_http_v3::Request;

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// The REST API route family (`/api/index.php/...`).
const ROUTE: &[u8] = b"/api/index.php";

/// The vendor's fixed always-forbidden field list (24.0.3).
const FORBIDDEN: [&[u8]; 4] = [b"pass", b"pass_crypted", b"pass_temp", b"api_key"];

const OP_CHARS: &[u8] = b"<>!=insotlke";

fn lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    if hay.len() < needle.len() { return false; }
    hay.iter().zip(needle).all(|(a, b)| lower(*a) == lower(*b))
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

fn is_op_char(b: u8) -> bool {
    let lb = lower(b);
    OP_CHARS.contains(&lb)
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b).all(|(x, y)| lower(*x) == lower(*y))
}

/// Is this criteria operand one of the two published bypass shapes?
/// Streaming scanner over the percent-decoded `sqlfilters` bytes:
///   criteria := '(' operand ':' op ':' value ')' — operand [A-Za-z0-9_.]+,
///   op from the vendor operator charset, value without parens.
/// Bypass if the operand has more than one dot (escapes the 24.0.2
/// single-prefix stripper) or names a fixed forbidden field in its final
/// component (24.0.2 misses `pass_temp`; the module enforces the whole
/// 24.0.3 list).
fn sqlfilters_is_attack(raw: &[u8]) -> bool {
    let mut opbuf = [0u8; 64];
    let mut oplen = 0usize;
    // states: 0 = idle (scan for '('), 1 = operand, 2 = operator, 3 = value
    let mut state = 0u8;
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
        match state {
            0 => {
                if b == b'(' {
                    state = 1;
                    oplen = 0;
                }
            }
            1 => {
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                    if oplen < opbuf.len() {
                        opbuf[oplen] = b;
                        oplen += 1;
                    }
                } else if b == b':' {
                    if oplen == 0 {
                        // '(:' cannot start a criteria operand
                        state = 0;
                    } else {
                        state = 2;
                    }
                } else {
                    // not a criteria start (e.g. '((' or '( )')
                    state = 0;
                }
            }
            2 => {
                if is_op_char(b) {
                    // operator continues
                } else if b == b':' {
                    state = 3;
                } else {
                    state = 0;
                }
            }
            3 => {
                if b == b')' {
                    // complete criteria: apply the fixed-version field gate
                    if operand_is_attack(&opbuf[..oplen]) {
                        return true;
                    }
                    state = 0;
                } else if b == b'(' {
                    // a '(' inside the value region invalidates the criteria
                    state = 0;
                }
                // any other byte is value content
            }
            _ => { state = 0; }
        }
    }
    false
}

/// The fixed 24.0.3 operand gate: neutralize (here: refuse) operands with
/// more than one dot, or whose final component names a forbidden field.
fn operand_is_attack(op: &[u8]) -> bool {
    let mut dots = 0usize;
    for &b in op {
        if b == b'.' {
            dots += 1;
        }
    }
    if dots > 1 {
        return true;
    }
    let last = match op.iter().rposition(|&b| b == b'.') {
        Some(p) => &op[p + 1..],
        None => op,
    };
    for f in FORBIDDEN.iter() {
        if eq_ci(last, f) {
            return true;
        }
    }
    false
}

/// Find the raw (urlencoded) value bytes of a form key, starting at `from`.
fn find_value(src: &[u8], key: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = src.len();
    let mut i = from;
    while i + key.len() <= n {
        let edge = i == 0 || src[i - 1] == b'&' || src[i - 1] == b'?';
        if edge {
            let mut m = true;
            for (j, kb) in key.iter().enumerate() {
                if lower(src[i + j]) != lower(*kb) {
                    m = false;
                    break;
                }
            }
            if m {
                let start = i + key.len();
                let mut end = start;
                while end < n && src[end] != b'&' && src[end] != b' '
                    && src[end] != b'\r' && src[end] != b'\n' {
                    end += 1;
                }
                return Some((start, end));
            }
        }
        i += 1;
    }
    None
}

fn request_is_attack(head: &[u8], body: &[u8]) -> bool {
    // Route gate: the REST API family.
    let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
    let reqline = &head[..line_end];
    let sp = reqline.iter().position(|&b| b == b' ').unwrap_or(0);
    if !starts_with_ci(&reqline[sp + 1..], ROUTE) {
        return false;
    }
    // The sqlfilters parameter rides the query string or a urlencoded body.
    for src in [head, body] {
        if let Some((s, e)) = find_value(src, b"sqlfilters=", 0) {
            if sqlfilters_is_attack(&src[s..e]) {
                return true;
            }
        }
    }
    false
}

struct DolibarrUsfSqlFiltersGuard;

impl RemediationModule<Request<'_>> for DolibarrUsfSqlFiltersGuard {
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
        if request_is_attack(head, body) {
            return Ok(Decision::Refuse);
        }
        Ok(Decision::Continue)
    }
}

pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    DolibarrUsfSqlFiltersGuard.evaluate(request, edits)
}