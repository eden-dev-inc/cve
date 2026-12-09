//! Exercise the rebuilt Proof V1 ABI with neutral inputs and a rejecting sink.

use eden_gateway_remediation::message::{ByteRange, INVALID, MessageInput, MutableBytes};
use eden_gateway_remediation::module::{BorrowedBytes, CONTINUE, EDIT, EditSink, ModuleOutput, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::{ABI_SYMBOL, Api, HeaderRanges, Input, VERSION};
use std::ffi::{c_char, c_int, c_void};
use std::mem::{size_of, transmute};
use std::ptr::from_mut;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

#[derive(Default, PartialEq, Debug)]
struct Calls {
    header: u32,
    edit: u32,
}

unsafe extern "C" fn header(context: *mut c_void, _: u32, _: *mut HeaderRanges) -> u32 {
    // The harness passes an exclusive call-local counter.
    unsafe { (*context.cast::<Calls>()).header += 1 };
    INVALID
}

unsafe extern "C" fn replace(context: *mut c_void, _: u32, _: u32, _: BorrowedBytes) -> i32 {
    // The harness passes an exclusive call-local counter and grants no writes.
    unsafe { (*context.cast::<Calls>()).edit += 1 };
    1
}

fn main() {
    // The isolated harness loads the exact locally rebuilt defensive module.
    let handle = unsafe { dlopen(c"./patch.bin".as_ptr(), 2) };
    assert!(!handle.is_null());
    let symbol = unsafe { dlsym(handle, ABI_SYMBOL.as_ptr()) };
    assert!(!symbol.is_null());
    let table = unsafe { transmute::<*mut c_void, unsafe extern "C" fn() -> *const Api>(symbol) };
    let api = unsafe { table().as_ref() }.expect("ABI descriptor");
    assert_eq!(api.header.version, VERSION);
    assert_eq!(api.header.table_size as usize, size_of::<Api>());
    assert_eq!(api.input_size as usize, size_of::<Input>());
    assert_eq!(api.output_size as usize, size_of::<ModuleOutput>());
    assert_eq!(api.sink_size as usize, size_of::<EditSink>());
    assert_eq!(api.message_size as usize, size_of::<MessageInput>());
    let expected_capabilities = match std::env::args().nth(1).as_deref() {
        Some("edit") => CONTINUE | REFUSE | EDIT | NEED_MORE,
        Some("no-edit") => CONTINUE | REFUSE | NEED_MORE,
        _ => panic!("Expected a reviewed capability profile."),
    };
    assert_eq!(api.capabilities, expected_capabilities);
    assert_eq!(api.required_inputs, 0);
    assert_eq!(api.state_bytes, 0);

    let evaluate = api.evaluate.expect("evaluate function");
    let original = *b"GET /health HTTP/1.1\r\nHost: proof.example\r\n\r\n";
    let mut request = original;
    let length = request.len().try_into().expect("small neutral request");
    for (arrived, complete, expected) in [(7, 0, (0, 3)), (length, 1, (0, 0)), (length, 2, (1, u32::MAX))] {
        let mut calls = Calls::default();
        let context = from_mut(&mut calls).cast();
        let mut state = [];
        let input = Input {
            message: MessageInput {
                prefix: BorrowedBytes { data: request.as_mut_ptr(), len: arrived as usize },
                extent: length,
                complete: u32::from(complete == 1),
                capabilities: 0,
                state: MutableBytes { data: state.as_mut_ptr(), len: state.len() },
                context,
                json_root_member: None,
                decode_zlib: None,
            },
            head_complete: complete,
            method: ByteRange { start: 0, end: 3 },
            target: ByteRange { start: 4, end: 11 },
            body: ByteRange { start: length, end: length },
            header_count: 1,
            header_at: header,
        };
        let sink = EditSink { context, replace };
        let mut output = ModuleOutput { decision: 42 };
        // All borrowed values are live until this synchronous call returns.
        let status = unsafe { evaluate(&input, &sink, &mut output) };
        assert_eq!((status, output.decision), expected);
        assert_eq!(calls, Calls::default());
        assert_eq!(request, original);
    }
    assert_eq!(unsafe { dlclose(handle) }, 0);
    println!("Proof V1 descriptor and neutral Continue, NeedMore, and invalid-input ABI calls verified.");
}
