# Sphinx 0.13 preview with the protocol SDK

Use the [matched CLI and SDK](README.md) for the [current sources](INDEX.md).
The current index leaves an entry unmeasured until it has a matching observation.

## Which check ran

| Preview column | What was observed |
| --- | --- |
| listener | The project passed the local CLI checks. Its executable ran in shadow mode and in enforcement on an HTTP/1.1 listener. |
| compile only | The unsigned ELF has its single expected export and zero imports. The listener comparison did not install it. |
| unmeasured | No matching record for the current project and cases. Check the changed inputs before reuse. |

[Project setup](README.md) · [Source and coverage index](INDEX.md)

## Repeat the listener comparison

Use a dedicated test interlay named `web`, an empty patch list and an isolated origin that returns HTTP 200 and counts requests. Keep real users and credentials out of the test. If your policy requires evidence, meet those requirements first.

1. Follow [the Linux setup](README.md#try-the-pyjwt-example). Run `eden patch build "$project"` and `eden patch test "$project"`. Compare the artifact digest and case count to the local results. Check the source and case files with `sha256sum "$project/src/lib.rs" "$project/vectors.json"`.
2. Run `eden interlay patch-policy get web` and check that the listener is running with no patches. As a baseline, send each recorded request to this test listener and confirm a single origin hit. Use the exact UTF-8 bytes of the decoded JSON string, including CRLF and body bytes. Keep the destination fixed to the test listener.
3. Run `eden patch install web "$project" --name trial --shadow`. Check that the reported digest matches the build and that the mode is `shadow`. Send each case once. After each request, read `eden interlay patch-policy get web` until one decision appears. Compare that decision, the HTTP status and the origin count with the table below.
4. Run `eden patch promote web trial`. Confirm the same digest and mode `enforce`. Repeat the cases and compare the change in the counters for each request.
5. Run `eden patch remove web trial --confirm`. Check that the patch list is empty before trying the next module. Recheck the baseline to confirm removal.

| Expected decision | Shadow status | Shadow origin hits | Enforced status | Enforced origin hits |
| --- | ---: | ---: | ---: | ---: |
| continue | 200 | 1 | 200 | 1 |
| refuse | 200 | 1 | 403 | 0 |

For each request exactly one of `continued` and `refused` must increase by one, with no increase in `errors`. A timeout, a missing or extra decision or an unexpected origin count leaves the case unconfirmed. Shadow evaluation is asynchronous. Wait for each decision before continuing. A paced run cannot establish throughput or completeness under load.
