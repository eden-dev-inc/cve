//! Borrowed HTTP views for patch authors. The host selects the protocol and grants.
//!
//! ```
//! use eden_gateway_remediation::http1::Request;
//! fn head_is_pending(request: &Request<'_>) -> bool {
//!     matches!(request.method(), Ok(eden_gateway_remediation::message::Availability::NeedMore))
//! }
//! ```

#![no_std]

pub use sdk::{RemediationModule, message, module};

/// Versionless HTTP/0.9 GET on an approved endpoint, without headers or a body.
pub mod http09 {
    pub use sdk::native_http_v3::Request;
}

/// Incremental HTTP/1.x requests. Choose the exact table when binding a host.
pub mod http1 {
    pub use sdk::native_http_v3::{Api, CAPABILITIES, Header, HeaderRanges, Input, Request, invoke, proof_v1 as proof, validation};
    pub use sdk::{native_http as unary, native_http_v2 as complete, native_http_v3 as incremental};
}

/// Decoded HTTP/2 requests.
pub mod http2 {
    pub use sdk::native_http2_v1::*;
}

/// Decoded HTTP/3 requests, responses and lifecycle events with distinct tables.
pub mod http3 {
    pub use sdk::native_http3_v1::*;
    pub use sdk::native_http3_v2::Response;
    pub use sdk::native_http3_v3::{Lifecycle, LifecycleEvent};
    pub use sdk::{native_http3_v2 as response, native_http3_v3 as lifecycle};
}

// Rust warns on a deprecated module import but skips its re-exported items.
// Aliases also warn on direct view and table imports without changing layouts.
macro_rules! previous_path {
    ($name:ident, $guide:literal, $($item:ident $(<$lt:lifetime>)?),+) => {
        #[doc(hidden)]
        #[deprecated(note = $guide)]
        pub mod $name {
            pub use sdk::$name::*;
            pub const VERSION: u32 = sdk::$name::VERSION;
            $(pub type $item $(<$lt>)? = sdk::$name::$item $(<$lt>)?;)+
        }
    };
}

previous_path!(native_http, "use http1::unary", Api, Input);
previous_path!(native_http_v2, "use http1::complete", Api, Request<'a>);
previous_path!(
    native_http_v3,
    "use http1::Request for HTTP/1.x or http09::Request for HTTP/0.9. Use http1::proof or http1::incremental for the table",
    Api,
    Input,
    Request<'a>
);
previous_path!(native_http2_v1, "use http2", Api, Input, Request<'a>);
previous_path!(native_http3_v1, "use http3", Api, Input, Request<'a>);
previous_path!(native_http3_v2, "use http3::response", Api, ResponseInput, Response<'a>);
previous_path!(native_http3_v3, "use http3::lifecycle", Api, LifecycleInput, Lifecycle<'a>);
