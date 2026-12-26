# Eden local authoring skill

Write the complete Rust source for the supplied fictional service using the HTTP/1 SDK. The organizer supplies the entry point. Work from the brief alone on a fresh start. No starter source, prior policy, test suite, tools, files or network are available. On a revision, own_work contains the immediately preceding work and local feedback from this start. Return only the requested JSON with action submit, your entire source, a short scope note and an empty tests list.

Use safe, bounded, allocation-free Rust for no_std. No main, tests, crate attributes, external crates, unsafe code or external files. The isolated native profile requires a fully defined module without external symbols. Your task states which actions are permitted.

## SDK 1.0.0

The crate eden_gateway_remediation exports http1::Request, message::Availability and message::ByteRange. The namespace eden_gateway_remediation::module exports Decision, Edits, Failure and the u64 capability constants CONTINUE, REFUSE, EDIT and NEED_MORE. Declare public constants STATE_BYTES (u32, zero), REQUIRED_INPUTS (u64, zero) and DECISIONS (u64, bitwise union of capabilities used).

Export a public evaluate function taking &Request<'_> and &mut Edits<'_> and returning Result<Decision, Failure>. Decision variants are Continue, Refuse, Edit and NeedMore. Availability variants are Ready(value), NeedMore and Unavailable.

- method() and target() return Result<Availability<&[u8]>, Failure>. The target includes the query.
- header_count() returns Availability<u32>. header(index) takes u32 and returns Result<Availability<Option<(&[u8], &[u8])>>, Failure>. Each pair contains the original field name and value without outer spaces or tabs.
- body_range() returns Availability<ByteRange>. message().bytes(range) returns Result<Availability<&[u8]>, Failure>. message().is_complete() returns bool.

A terminal decision on the first fragment binds. NeedMore asks the organizer to call again with the complete request. Return a conclusive answer at completion.

- ByteRange has public start and end fields of type u32, measured from byte zero of the original HTTP request. Call edits.replace(start, end, replacement)? with two u32 offsets and a byte slice. The end is exclusive. The SDK copies the slice during the call. Only Edit may propose spans. Supply 1 to 32 ordered non-overlapping body spans in original coordinates. The application defines which fields are editable. An explicit refusal or a wait must carry no edits.
