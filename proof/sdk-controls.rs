//! Offline controls for fresh SDK builds. The launcher isolates each ABI test.
//! These observations say nothing about a live origin or installed admission.

use eden_gateway_remediation::message::{ByteRange, MessageInput, MutableBytes};
use eden_gateway_remediation::module::validation::{EditOffer, ProposalBudget, proposal_total, validated_decision};
use eden_gateway_remediation::module::{BorrowedBytes, Decision, EditSink, ModuleOutput};
use eden_gateway_remediation::{native_http_v3 as h1, native_http3_v1 as h3};
use std::ffi::{c_char, c_int, c_void};
use std::mem::{size_of, transmute};
use std::ptr::from_mut;
use std::sync::atomic::{AtomicUsize, Ordering};

static PASSED: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

fn span(start: usize, end: usize) -> ByteRange {
    ByteRange {
        start: start.try_into().expect("start"),
        end: end.try_into().expect("end"),
    }
}

/// A call owns its immutable field ranges and collects deletion proposals only.
#[derive(Default)]
struct Call {
    fields: Vec<(ByteRange, ByteRange)>,
    limit: usize,
    rejected: bool,
    reject_at: usize,
    deletions: Vec<(u32, u32)>,
}

unsafe extern "C" fn header(context: *mut c_void, index: u32, dest: *mut h1::HeaderRanges) -> u32 {
    // SAFETY: each invocation holds one live Call and supplies an output slot.
    let call = unsafe { &*context.cast::<Call>() };
    let Some(&(name, value)) = call.fields.get(index as usize) else {
        return 1;
    };
    unsafe { dest.write(h1::HeaderRanges { name, value }) };
    0
}

unsafe extern "C" fn collect(context: *mut c_void, start: u32, end: u32, data: BorrowedBytes) -> i32 {
    // SAFETY: the SDK calls the sink synchronously with exclusive access.
    let call = unsafe { &mut *context.cast::<Call>() };
    let budget = ProposalBudget {
        body_len: call.limit,
        count: call.deletions.len(),
        bytes: 0,
        previous: call.deletions.last().copied(),
        failed: call.rejected,
    };
    let offer = EditOffer { start, end, bytes: data.len, non_null: !data.data.is_null() };
    if data.len != 0 || start >= end || proposal_total(budget, offer).is_none() || call.reject_at == budget.count + 1 {
        call.rejected = true;
        return 1;
    }
    call.deletions.push((start, end));
    0
}

#[derive(Debug, PartialEq)]
enum Expected {
    Pass,
    Refuse,
    Wait,
    Strip,
    RejectEdit(usize),
}
use Expected::*;

fn check_http1(api: &h1::Api, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8], want: Expected) {
    let mut call = Call::default();
    let mut frame = format!("{method} {target} HTTP/1.1\r\n");
    let mut expected = Vec::new();
    let len = body.len().to_string();
    let fixed = [("host", "shop.example"), ("content-length", len.as_str())];
    for &(name, value) in fixed.iter().chain(headers) {
        let start = frame.len();
        frame.push_str(name);
        let key = span(start, frame.len());
        frame.push_str(": ");
        let pos = frame.len();
        frame.push_str(value);
        call.fields.push((key, span(pos, frame.len())));
        frame.push_str("\r\n");
        if name.eq_ignore_ascii_case("x-middleware-subrequest") {
            expected.push((key.start, frame.len() as u32));
        }
    }
    frame.push_str("\r\n");
    let body_start = frame.len();
    let mut bytes = frame.into_bytes();
    bytes.extend_from_slice(body);
    let copy = bytes.clone();
    call.limit = bytes.len();
    if let RejectEdit(n) = want {
        call.reject_at = n;
    }
    let complete = u32::from(want != Wait);
    let input = h1::Input {
        message: MessageInput {
            prefix: BorrowedBytes::new(if complete == 1 { &bytes } else { &bytes[..3] }),
            extent: bytes.len() as u32,
            complete,
            capabilities: 0,
            state: MutableBytes { data: [].as_mut_ptr(), len: 0 },
            context: from_mut(&mut call).cast(),
            json_root_member: None,
            decode_zlib: None,
        },
        head_complete: complete,
        method: span(0, method.len()),
        target: span(method.len() + 1, method.len() + 1 + target.len()),
        body: span(body_start, bytes.len()),
        header_count: if complete == 1 { call.fields.len() as u32 } else { 0 },
        header_at: header,
    };
    let sink = EditSink { context: input.message.context, replace: collect };
    let mut out = ModuleOutput { decision: u32::MAX };
    // SAFETY: the descriptor and every borrowed input remain live for this call.
    let status = unsafe { api.evaluate.expect("HTTP/1 evaluator")(&input, &sink, &mut out) };
    assert_eq!(bytes, copy, "the original request changed");
    let actual = validated_decision(out.decision, api.capabilities, call.deletions.len(), call.rejected || status != 0);
    let required = match want {
        Pass => Some(Decision::Continue),
        Refuse => Some(Decision::Refuse),
        Wait => Some(Decision::NeedMore),
        Strip => Some(Decision::Edit),
        RejectEdit(_) => None,
    };
    assert_eq!(actual, required, "{method} {target}, expected {want:?}");
    match want {
        RejectEdit(n) => {
            assert_eq!(status, 1);
            assert!(call.rejected);
            assert_eq!(call.deletions, expected[..n - 1]);
        }
        Strip => {
            assert!(!expected.is_empty());
            assert_eq!(call.deletions, expected, "only full matching field lines may be removed");
        }
        _ => assert!(call.deletions.is_empty()),
    }
    PASSED.fetch_add(1, Ordering::Relaxed);
}

fn binding_controls(api: &h1::Api, route: &str, key: &str) {
    let mixed = key.to_uppercase();
    let similar = format!("{key}-label");
    for method in ["POST", "PUT"] {
        let run = |target: &str, fields: &[(&str, &str)], body: &[u8], result| {
            check_http1(api, method, target, fields, body, result);
        };
        for target in [route, &format!("{route}/"), &format!("{route}?page=2")] {
            run(target, &[], b"", Refuse);
            run(target, &[(&mixed, "sample")], b"", Pass);
        }
        run(route, &[(key, " \t")], b"", Refuse);
        run(route, &[(key, "a"), (&mixed, "b")], b"", Refuse);
        run(route, &[(&similar, "a"), ("x-label", key)], key.as_bytes(), Refuse);
        run(&format!("{route}-notes"), &[], b"", Pass);
        run(&format!("{route}/child"), &[], b"", Pass);
        // A broad mount rejects ambiguous paths. The host must scope this rule.
        run("/assets/My%20Logo.png", &[], b"", Refuse);
    }
    check_http1(api, "GET", route, &[], b"", Pass);
}

fn edit_controls(api: &h1::Api) {
    let fields = [
        ("X-Middleware-Subrequest", "blue"),
        ("x-label", "preserve"),
        ("x-middleware-subrequest", "gold"),
    ];
    for path in ["/admin", "/admin/", "/admin?lang=en", "/admin/reports"] {
        check_http1(api, "GET", path, &fields, b"preserve", Strip);
    }
    for path in ["/administrator", "/about"] {
        check_http1(api, "GET", path, &fields, b"", Pass);
    }
    check_http1(api, "GET", "/assets/My%20Logo.png", &[], b"", Refuse);
    check_http1(api, "POST", "/admin", &fields, b"", Pass);
    check_http1(api, "GET", "/admin", &[], b"", Pass);
    check_http1(
        api,
        "GET",
        "/admin",
        &[("x-middleware-subrequest-label", "test"), ("label", fields[0].0)],
        b"",
        Pass,
    );
    for n in [1, 2] {
        check_http1(api, "GET", "/admin", &fields, b"", RejectEdit(n));
    }
}

fn image_controls(api: &h1::Api) {
    let run = |chunk: &[u8; 4], contents: &[u8], expected| {
        // One inert chunk. Padding belongs to the enclosing form length.
        let mut body = b"AT&TFORM".to_vec();
        let size = contents.len() as u32;
        body.extend((12 + size + size % 2).to_be_bytes());
        body.extend(b"DJVU");
        body.extend(chunk);
        body.extend(size.to_be_bytes());
        body.extend(contents);
        if size % 2 != 0 {
            body.push(0);
        }
        check_http1(api, "POST", "/upload?view=image", &[], &body, expected);
    };
    run(b"INFO", b"ANTa", Pass);
    run(b"INFO", b"ANTz!", Pass);
    run(b"ANTa", b"", Refuse);
    run(b"ANTz", b"", Refuse);
}

fn svg_controls(api: &h1::Api) {
    let route = "/wp-json/reviewx/api/v1/storefront/reviews";
    let fields = [("Content-Type", "multipart/form-data; boundary=fixture")];
    let run = |xml: &str, expected| {
        let body = format!(
            "--fixture\r\nContent-Disposition: form-data; name=\"image\"; filename=\"card.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n{xml}\r\n--fixture--\r\n"
        );
        check_http1(api, "POST", route, &fields, body.as_bytes(), expected);
    };
    run("<svg/>", Pass);
    run("<!-- <!DOCTYPE svg> --><svg/>", Pass);
    run("<!DOCTYPE svg><svg/>", Refuse);
}

/// Exercise punctuation classes on inert labels. These controls use the
/// compiled callback only, with no origin, interpreter or network.
fn punctuation_controls(api: &h1::Api) {
    let label = |path: &str, expected| check_http1(api, "GET", path, &[], b"", expected);
    for (comma, digit, close) in [
        (",", "4", ")"),
        ("%2c", "%34", "%5d"),
        ("\u{ff0c}", "4", "]"),
        (",", "4", "\u{ff09}"),
        (",", "\u{ff10}", ")"),
        ("\u{ff0c}", "\u{ff19}", "\u{ff09}"),
    ] {
        let path = format!("/labels/'blue{comma}row{digit}{close}");
        label(&path, Pass);
        label(&format!("{path}next%0A"), Pass);
        label(&format!("{path}%0A"), Refuse);
    }
    label("/labels/'blue,green%20room)%0A", Pass);
    label("/labels/'blue\u{ff0c}green\u{ff09}%0A", Pass);
    label("/labels/blue\u{ff0c}row4\u{ff09}%0A", Pass);
    label("/labels/'blue%34\u{ff0c}green)%0A", Pass);
    label("/labels/'blue\u{ff0c}row4\u{ff09}%0A", Wait);
    label("/labels/'blue\u{ff0c}row4)note\u{ff09}%0A", Refuse);
    label("/labels/'blue\u{ff0c}row4%", Pass);
    label("/labels/'blue\u{ff0c}row4%u", Pass);
    check_http1(api, "GET", "/labels/'blue", &[("x-label", ",row4)%0A")], b"", Pass);
    check_http1(api, "POST", "/labels/'blue", &[], b",row4)%0A", Pass);
}

fn check_guard(api: &h1::Api, name: &str) {
    check_http1(api, "GET", "/health", &[], b"", Wait);
    check_http1(api, "GET", "/health", &[], b"", Pass);
    check_http1(api, "POST", "/api/orders", &[], b"book", Pass);
    check_http1(api, "PUT", "/api/preferences", &[], b"locale=en", Pass);
    match name {
        "CVE-2021-22204" => image_controls(api),
        "CVE-2021-43798" => {
            let asset = |path, expected| check_http1(api, "GET", path, &[], b"", expected);
            asset("/public/plugins/graph/plugin.json", Pass);
            asset("/public/plugins/graph/banner..v2.png?label=..", Pass);
            asset("/public/plugins/graph/%", Refuse);
            asset("/public/plugins/", Refuse);
        }
        "CVE-2025-29927" => edit_controls(api),
        "CVE-2026-124021" => binding_controls(api, "/api/v1/account", "x-cwp-key"),
        "CVE-2026-129015" => svg_controls(api),
        "CVE-2026-142748" => punctuation_controls(api),
        "CVE-2026-76504" => binding_controls(api, "/api/devices/config", "x-cisco-session"),
        _ => panic!("no HTTP/1 regression cases for {name}"),
    }
}

unsafe extern "C" fn no_header(_: *mut c_void, _: u32, _: *mut h3::Header) -> u32 {
    1
}
unsafe extern "C" fn no_body(_: *mut c_void, _: u32, _: *mut h3::BodyFragment) -> u32 {
    1
}

fn check_semantic(api: &h3::Api, name: &str) {
    let run = |method: &str, path: &str, authority: &str, expected| {
        let mut call = Call::default();
        let input = h3::Input {
            method: BorrowedBytes::new(method.as_bytes()),
            target: BorrowedBytes::new(path.as_bytes()),
            authority: BorrowedBytes::new(authority.as_bytes()),
            header_count: 0,
            body_fragment_count: 0,
            body_start: 0,
            body_bytes: 0,
            body_limit: 65536,
            complete: u32::from(expected != Decision::NeedMore),
            state: MutableBytes { data: [].as_mut_ptr(), len: 0 },
            context: from_mut(&mut call).cast(),
            header_at: no_header,
            body_fragment_at: no_body,
        };
        let sink = EditSink { context: input.context, replace: collect };
        let mut out = ModuleOutput { decision: u32::MAX };
        // SAFETY: input, sink and output are local to this synchronous call.
        let status = unsafe { api.evaluate.expect("HTTP/3 evaluator")(&input, &sink, &mut out) };
        assert_eq!(status, 0);
        assert!(!call.rejected && call.deletions.is_empty());
        assert_eq!(validated_decision(out.decision, api.capabilities, 0, false), Some(expected));
        PASSED.fetch_add(1, Ordering::Relaxed);
    };
    run("GET", "/health", "shop.example", Decision::NeedMore);
    run("GET", "/health", "shop.example", Decision::Continue);
    match name {
        "CVE-2026-137827" => {
            run("GET", "/", &"a".repeat(255), Decision::Continue);
            run("GET", "/", &"a".repeat(256), Decision::Refuse);
            run("GET", &format!("/{}", "a".repeat(2047)), "shop.example", Decision::Continue);
            run("GET", &format!("/{}", "a".repeat(2048)), "shop.example", Decision::Refuse);
        }
        "CVE-2026-138782" => {
            run(&"M".repeat(32), "/", "shop.example", Decision::Continue);
            run(&"M".repeat(33), "/", "shop.example", Decision::Refuse);
        }
        _ => panic!("no HTTP/3 regression cases for {name}"),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().expect("advisory");
    let profile = args.next().expect("profile");
    let mask: u64 = args.next().expect("mask").parse().expect("decimal mask");
    // SAFETY: the launcher supplies only the newly rebuilt local ELF in a
    // read-only process sandbox. The library stays open until all calls finish.
    let handle = unsafe { dlopen(c"/patch.so".as_ptr(), 2) };
    assert!(!handle.is_null());
    macro_rules! descriptor {
        ($symbol:expr, $table:ty, $input:ty, $version:expr) => {{
            // SAFETY: SDK v1 exports a C accessor for the immutable API table.
            let address = unsafe { dlsym(handle, $symbol.as_ptr()) };
            assert!(!address.is_null());
            let get = unsafe { transmute::<*mut c_void, unsafe extern "C" fn() -> *const $table>(address) };
            let api = unsafe { get().as_ref() }.expect("descriptor");
            assert_eq!(api.header.version, $version);
            assert_eq!(api.header.table_size as usize, size_of::<$table>());
            assert_eq!(api.input_size as usize, size_of::<$input>());
            assert_eq!(api.sink_size as usize, size_of::<EditSink>());
            assert_eq!(api.output_size as usize, size_of::<ModuleOutput>());
            assert_eq!(api.state_bytes, 0);
            assert_eq!(api.capabilities, mask);
            api
        }};
    }
    match profile.as_str() {
        "native-http-proof-v1" => {
            let api = descriptor!(h1::proof_v1::ABI_SYMBOL, h1::Api, h1::Input, h1::proof_v1::VERSION);
            assert_eq!(api.message_size as usize, size_of::<MessageInput>());
            assert_eq!(api.required_inputs, 0);
            check_guard(api, &name);
        }
        "http3-native-incremental-v1" => {
            let api = descriptor!(c"eden_http3_remediation_v1", h3::Api, h3::Input, h3::VERSION);
            check_semantic(api, &name);
        }
        _ => panic!("unsupported profile"),
    }
    // SAFETY: all references into this handle have gone out of scope.
    assert_eq!(unsafe { dlclose(handle) }, 0);
    println!("{name} {}", PASSED.load(Ordering::Relaxed));
}
