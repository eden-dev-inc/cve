//! Compiler entry for a separately extracted safe Rust HTTP/1 patch callback.
//!
//! The driver controls this adapter, the SDK, the compiler and the linker.
//! The compiled image remains inert until the verifier establishes its proof.

#![no_std]

use core::panic::PanicInfo;
use eden_gateway_remediation::message::{self, MessageInput};
use eden_gateway_remediation::module::{ApiHeader, Decision, EditSink, Edits, Failure, ModuleOutput, RemediationModule};
use eden_gateway_remediation::native_http_v3::{proof_v1 as http, Api, Input, Request};

/// The author supplies the safe callback and its declared resource requirements.
#[path = "patch.rs"]
#[forbid(unsafe_code)]
mod patch;

const _: () = {
    assert!(patch::STATE_BYTES as usize <= message::MAX_STATE_BYTES);
    assert!(patch::DECISIONS != 0 && patch::DECISIONS & !http::CAPABILITIES == 0);
    assert!(patch::REQUIRED_INPUTS & !(message::JSON_ROOT_MEMBER | message::DECODE_ZLIB) == 0);
};

/// The proof must exclude panic from all admitted invocations.
#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Connect the supplied callback to the shared borrow and edit sink contract.
struct Patch;

impl<'a> RemediationModule<Request<'a>> for Patch {
    fn evaluate(&self, request: &Request<'a>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
        patch::evaluate(request, edits)
    }
}

/// Adapt the host-owned input and output memory for one synchronous callback.
///
/// # Safety
/// The host supplies the live disjoint ABI borrows required by [`http::invoke`].
unsafe extern "C" fn evaluate(input: *const Input, sink: *const EditSink, output: *mut ModuleOutput) -> i32 {
    // SAFETY: The host owns these descriptors for the duration of the call.
    unsafe { http::invoke(&Patch, input, sink, output) }
}

/// Immutable declaration using the existing native HTTP Proof V1 layout.
static API: Api = Api {
    header: ApiHeader {
        version: http::VERSION,
        table_size: core::mem::size_of::<Api>() as u32,
    },
    input_size: core::mem::size_of::<Input>() as u32,
    output_size: core::mem::size_of::<ModuleOutput>() as u32,
    sink_size: core::mem::size_of::<EditSink>() as u32,
    message_size: core::mem::size_of::<MessageInput>() as u32,
    state_bytes: patch::STATE_BYTES,
    capabilities: patch::DECISIONS,
    required_inputs: patch::REQUIRED_INPUTS,
    evaluate: Some(evaluate),
};

/// Return the sole host-defined ABI export for the compiled patch.
// SAFETY: The measured driver links this one adapter into each image.
#[unsafe(no_mangle)]
pub extern "C" fn eden_http_proof_remediation_v1() -> *const Api {
    &API
}
