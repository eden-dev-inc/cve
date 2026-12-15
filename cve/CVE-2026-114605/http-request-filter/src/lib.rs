//! dnspython Compression Pointer Chain Guard for CVE-2026-114605 (native HTTP
//! Proof V1 authored view, refusal-only).
//!
//! dnspython before 2.9.0 followed attacker-controlled DNS name compression
//! pointers in `dns.name.from_wire_parser()` without a hop limit. A crafted
//! DNS wire message could force excessive pointer traversal during name
//! decompression and consume CPU. Version 2.9.0 limits the decompression chain
//! to 16 pointers (`PointerChainTooLong`).
//!
//! This callback guards the HTTP delivery vehicle (RFC 8484 DNS over HTTPS): a
//! complete request whose Content-Type is `application/dns-message` has its
//! wire body parsed for question and resource-record owner names. A name whose
//! compression pointer chain exceeds 16 hops refuses. Non-DoH requests,
//! ordinary DNS messages and messages with no long chain continue unchanged.
//! The module holds no state and performs no edits.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// No state persists between invocations.
pub const STATE_BYTES: u32 = 0;
/// The callback can continue, refuse, or await more original input.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The callback uses only the standard message and header-readiness views.
pub const REQUIRED_INPUTS: u64 = 0;

/// dnspython 2.9.0's decompression pointer chain limit.
const MAX_POINTER_HOPS: usize = 16;
/// Stop work when message name walking exceeds this many loop steps.
const MAX_WALK_STEPS: usize = 2_000_000;

/// Fold an ASCII letter to lowercase and leave every other byte unchanged.
fn lower(byte: u8) -> u8 {
    if byte >= b'A' && byte <= b'Z' {
        byte + 32
    } else {
        byte
    }
}

/// Compare a header name with a lowercase ASCII literal, ignoring case.
fn header_name_is(name: &[u8], expected: &[u8]) -> bool {
    if name.len() != expected.len() {
        return false;
    }
    let mut index = 0;
    while index < name.len() {
        if lower(name[index]) != expected[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// True when a Content-Type value names `application/dns-message`.
fn is_dns_message(value: &[u8]) -> bool {
    let mut boundary = 0;
    while boundary < value.len() && value[boundary] != b';' {
        boundary += 1;
    }
    let mut start = 0;
    let mut end = boundary;
    while start < end && (value[start] == b' ' || value[start] == b'\t') {
        start += 1;
    }
    while end > start && (value[end - 1] == b' ' || value[end - 1] == b'\t') {
        end -= 1;
    }
    let media = b"application/dns-message";
    if end - start != media.len() {
        return false;
    }
    let mut index = 0;
    while index < media.len() {
        if lower(value[start + index]) != media[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Big-endian 16-bit field at `offset`.
fn be16(bytes: &[u8], offset: usize) -> usize {
    ((bytes[offset] as usize) << 8) | bytes[offset + 1] as usize
}

/// Walk one DNS wire name. Returns `Some((wire_end, exceeded))` on a
/// well-formed name prefix, or `None` when the message is truncated or
/// malformed in a way dnspython rejects before the CPU-heavy path. `exceeded`
/// is true when the compression pointer chain passes `MAX_POINTER_HOPS` or the
/// shared walk budget is spent.
fn walk_name(message: &[u8], start: usize, steps: &mut usize) -> Option<(usize, bool)> {
    let mut offset = start;
    let mut biggest = start;
    let mut hops = 0usize;
    let mut wire_end = 0usize;
    let mut in_wire = true;
    loop {
        if *steps == 0 {
            return Some((wire_end, true));
        }
        *steps -= 1;
        if offset >= message.len() {
            return None;
        }
        let count = message[offset] as usize;
        if count == 0 {
            if in_wire {
                wire_end = offset + 1;
            }
            return Some((wire_end, false));
        }
        if count >= 0xC0 {
            if offset + 1 >= message.len() {
                return None;
            }
            let target = ((count & 0x3F) << 8) | message[offset + 1] as usize;
            if in_wire {
                wire_end = offset + 2;
                in_wire = false;
            }
            if target >= biggest {
                return None;
            }
            biggest = target;
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return Some((wire_end, true));
            }
            offset = target;
            continue;
        }
        if count < 0x40 {
            offset += 1 + count;
            if offset > message.len() {
                return None;
            }
            continue;
        }
        return None;
    }
}

/// True when a question or resource-record owner name carries a compression
/// pointer chain longer than the dnspython decompression limit.
fn message_has_long_chain(message: &[u8]) -> bool {
    if message.len() < 12 {
        return false;
    }
    let questions = be16(message, 4);
    let answers = be16(message, 6);
    let authorities = be16(message, 8);
    let additionals = be16(message, 10);
    let mut steps = MAX_WALK_STEPS;
    let mut offset = 12usize;
    let mut question = 0usize;
    while question < questions {
        let (end, exceeded) = match walk_name(message, offset, &mut steps) {
            Some(result) => result,
            None => return false,
        };
        if exceeded {
            return true;
        }
        offset = end;
        if offset + 4 > message.len() {
            return false;
        }
        offset += 4;
        question += 1;
    }
    let records = answers.saturating_add(authorities).saturating_add(additionals);
    let mut record = 0usize;
    while record < records {
        let (end, exceeded) = match walk_name(message, offset, &mut steps) {
            Some(result) => result,
            None => return false,
        };
        if exceeded {
            return true;
        }
        offset = end;
        if offset + 10 > message.len() {
            return false;
        }
        let rdlength = be16(message, offset + 8);
        offset += 10;
        if offset + rdlength > message.len() {
            return false;
        }
        offset += rdlength;
        record += 1;
    }
    false
}

/// Refuse a DoH request whose DNS wire body carries a long pointer chain.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut dns_message = false;
    let mut index = 0u32;
    while index < count {
        match request.header(index)? {
            Availability::Ready(Some((name, value))) => {
                if header_name_is(name, b"content-type") && is_dns_message(value) {
                    dns_message = true;
                }
            }
            Availability::Ready(None) => break,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        }
        index += 1;
    }
    if !dns_message {
        return Ok(Decision::Continue);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    match request.message().bytes(range)? {
        Availability::Ready(body) => {
            if message_has_long_chain(body) {
                return Ok(Decision::Refuse);
            }
        }
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }
    Ok(Decision::Continue)
}
