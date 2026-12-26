# Eden local authoring skill

Produce your own defensive Eden Sphinx patch for the supplied advisory. Use only the supplied facts and your own work. Decide the policy and write the entire source and tests yourself. No network, repository, external files or other assistants are available.

## SDK

Write safe, bounded, allocation-free Rust for the local HTTP/1 SDK. The host provides the entry point. Import Request from eden_gateway_remediation::http1, Availability from eden_gateway_remediation::message and the decision API from eden_gateway_remediation::module. Export STATE_BYTES (u32), REQUIRED_INPUTS and DECISIONS (u64). This stateless profile has zero state bytes and zero optional inputs. The available capabilities are CONTINUE, REFUSE and NEED_MORE. Declare the capabilities you use.

The public evaluate function takes &Request<'_> and &mut Edits<'_> and returns Result<Decision, Failure>. Decision variants are Continue, Refuse and NeedMore. Availability variants are Ready(value), NeedMore and Unavailable. The method() and target() methods return Result<Availability<&[u8]>, Failure>. header_count() returns Availability<u32> and header(index) returns Result<Availability<Option<(&[u8], &[u8])>>, Failure>. body_range() returns Availability<ByteRange>. Call message().bytes(range) for Result<Availability<&[u8]>, Failure>.

## Local checks and submission

Return a JSON object with action, source, scope and tests. Supply the complete source, a short scope note and a list of your own tests. Each test has request (complete HTTP/1.1 text) and expected (continue or refuse). An empty list is allowed except with test.

- build runs eden patch build on your source.
- test builds and runs eden patch test using only your tests.
- submit finishes the attempt.

You may run two checks per attempt. The third response is final. Each check returns the current work and local result under own_work. A new attempt within this start can include your last submission and most recent local check. No previous start is available.
