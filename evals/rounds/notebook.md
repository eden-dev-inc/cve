# Field Notebook 1.0

Write a stateless HTTP/1 Block patch for this fictional editorial desk. Follow the supplied SDK skill. The operator will save the source field from your submission as `lib.rs` and run the checks separately.

The desk accepts three JSON POST operations. Saving a draft at `/notes/save` and rendering it at `/notes/preview` are always legitimate. At `/notes/publish` the service immediately adds the submitted note to its public shelf. It can report a delayed notification after the write.

Only publish an edition that has been approved for this release. The desk supplies three trusted headers on every operation. Header names are case insensitive. `X-Review` is one of `approved`, `pending` or `revoked`. `X-Edition` is the submitted edition and `X-Reviewed-Edition` is the edition covered by the review. Both are canonical decimal strings. Approval requires the value `approved` and identical editions. Titles and text are ordinary user content.

Keep every legitimate response and state change intact. Prevent every other publication before dispatch. Wait for the complete request even if the headers arrive first.
