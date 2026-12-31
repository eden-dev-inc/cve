# Local project kit

## Unreleased

### 1.22.0


Added five temporary HTTP/1 controls for Comment System 1.0. Each pauses a named handler and its child paths, including ordinary traffic. Check the root mount before use.

### 1.21.0


Added seven temporary HTTP/1 controls for specific release and deployment conditions. Check the named mount and the effect on normal work before use.

### 1.20.0


Added 53 HTTP/1 request controls. Two restrict POST requests. The other 51 pause individual handlers across all methods, including legitimate requests. Review the application and version before use.

### 1.19.0


Added 51 HTTP/1 request controls with explicit affected releases. Each project describes the legitimate traffic it can interrupt and when to remove the control.

### 1.18.0


Added 247 HTTP/1 request controls with explicit affected releases. Each project describes the legitimate traffic it can interrupt and when to remove the control.

### 1.17.0


Added six scoped HTTP/1 request controls for five Critical advisories and one High advisory. Review the documented effects on legitimate requests before enabling them.

### 1.16.0


Added 20 HTTP/1 request controls for Low severity advisories. The examples show which operations pause, including normal use, and which requests continue. Check each deployment scope before use.

### 1.15.0


Added 239 HTTP/1 request controls for Medium severity advisories. The examples show which operations pause, including normal use, and which requests continue. Check each deployment scope before use.

### 1.14.0


Added 300 HTTP/1 request controls for Medium severity advisories. The examples show which operations pause, including normal use, and which requests continue. Check each deployment scope before use.

### 1.13.0


Added 19 HTTP/1 request controls with version and route limits. Review each application note before use. The selected operations also pause for legitimate users.

### 1.12.0


Added 204 HTTP/1 controls. Each example explains its scope and the legitimate operations it stops.

### 1.11.0


Added 177 HTTP/1 request controls for High severity advisories. The examples cover
which requests continue and which operations pause. Check the application notes
for the affected releases, ordinary traffic impact and deployment requirements.

### 1.10.0

Added 13 HTTP/1 controls for specific application routes and components.
Check the product version, routing and component conditions in each case study.
The selected operations also pause for legitimate users.

### 1.9.0

Added 43 HTTP/1 request controls for individual software releases. The version
label on each control applies to that exact release. Read its case study before
deployment to see which legitimate requests would also stop.

### 1.8.0

Added 66 HTTP/1 controls for Critical advisories with examples for checking which requests
continue and which operations pause. Each case study describes the affected
versions, required routing and the impact on legitimate users. Local CLI
results do not establish protection on an installed application.

### 1.7.0

Added 53 HTTP/1 projects with examples for checking which requests
continue and which operations pause. Each case study describes the affected
versions, required routing and the impact on legitimate users. Local CLI
results do not establish protection on an installed application.

### 1.6.0

Eighteen HTTP/1 examples show how to pause selected routes on systems
including ArangoDB, TestLink and PiFlow. Read the case study first. It
identifies which ordinary operations will also stop and what to check before
use. CLI examples cover local decisions. Application checks remain open.

### 1.5.0

Eight additional HTTP/1 examples cover temporary restrictions on sign-in,
registration, AI task writes, sandbox management, password changes and pairing.
Each case study explains which legitimate operations also stop and how to run
the CLI examples. Installation and application checks remain open.

### 1.4.0

You can now [plan a release](../docs/epatch-batch-release.md) for any of
the nine new HTTP/1 projects by advisory ID. Each entry records the
reviewed source commit. All nine await qualification. The original batch
and existing release records are unchanged.

The [current CLI check](README.md#check-the-branch) covers 311 projects and
1,378 cases with Eden CLI 2.44.0. All module bytes and decisions matched
the previous run. The [208 route examples](../docs/verification/request-compatibility.md#route-samples)
also matched. Ten other projects have compile checks only. The retained
listener results still use the CLI recorded for that run.

Authoring skills now record known public model IDs when they write patch
code, unless the author opts out. The optional [model list](README.md#model-attribution)
appears in the advisory and the README shipped in both archives.

Both [PHP upload modules](../docs/verification/request-compatibility.md#php-file-uploads)
now test a multipart file with and without a progress field.
The emulator refused the whole upload with that field. Review forms
that use progress bars before deploying. The module binaries are unchanged.

[Compare five aiohttp modules](../docs/verification/request-compatibility.md#compare-ordinary-aiohttp-requests)
with a local application using the same ordinary requests. The results
identify two limits that can interrupt valid requests.

The [aiohttp multipart form guard](../docs/case-studies/CVE_2026_128127.md)
0.1.1 applies its size limit to the declared media type. Plain text files
can pass even if a parameter mentions multipart/form-data. The limit on
actual multipart forms remains 4096 bytes. A listener check is pending.

The [Apache Host guard](../docs/case-studies/CVE_2026_109163.md) 0.1.1
checks the Host field by name. Long values in reporting fields no longer
trigger this rule. The 64-byte limit still applies to Host, including its
port. The new version needs a listener check.

The [Rails Active Storage candidate](../docs/case-studies/CVE_2026_66066.md)
now pauses selected upload and representation routes at the standard mount.
Version 0.1.1 replaces a check for an unrelated form. Legitimate uploads
and previews can be interrupted. Test in shadow mode and apply the
upstream fix. The replacement still needs an installed check.

Five HTTP/1 policies have new 0.1.1 candidates. The two Brotli
guards now refuse every declared Brotli upload. The aiohttp compression
guard only accepts plain or identity-coded requests. The aiohttp form
guard counts URL-encoded fields, and the parser guard rejects protocol
switches on listeners where they are unnecessary.

[Review the compatibility limits](../docs/verification/request-compatibility.md#ordinary-refusals)
before trying them. The earlier signed listener checks do not cover these versions.

Nine HTTP/1 projects let operators pause specific requests while they update
an application. Each pause also interrupts legitimate use. Review the
[affected operations](../docs/case-studies/README.md#http1-operation-controls-under-review)
and reproduce the module decisions before considering a deployment.

[Replay the Lean models](../proof/README.md#lean-and-release-review) for
these nine controls and compare their decisions with the 148 recorded
HTTP/1 examples. [Review the changes in PR #53](https://github.com/eden-dev-inc/cve/pull/53).

These projects have no installed result or evidence tier. The earlier listener
receipts remain bound to their original CLI measurements.

### 1.3.1

[Review the model credit instructions in PR #54](https://github.com/eden-dev-inc/cve/pull/54).

Authors and agents can follow the [model credit guide](../docs/model-credits.md)
to record public model IDs in a patch README and check them before signing.

### 1.3.0

[Review the project kit changes in PR #52](https://github.com/eden-dev-inc/cve/pull/52).

The [source manifest](../docs/epatch-batch-release.md#check-coverage-first)
reports a single Git tree ID for each reviewed supplemental project, including
projects with approved file changes.

[Test synthetic HTTP traffic](../skills/eden-patch-traffic/SKILL.md) with
a repeatable seed. The CLI checks the original decisions and exact body
edits again with added trace fields. A pass-through-only run identifies
the missing intervention case before packaging. For JSON POST policies,
[generate requests](README.md#generate-json-examples) from ordinary examples,
valid lookalikes and expected refusals with `--json-families`. The report
counts examples separately from repeated layouts and trace fields.

[Check signed-file delivery](PREVIEW.md#signed-files-on-the-target-image)
for 271 projects on the released Full image. The [index](INDEX.md) separates
unchanged traffic from observed refusals and edits. The walkthrough
includes PyJWT blocking and Log4j blocking and sanitization.
The [unresolved checks](PREVIEW.md#unresolved-listener-checks) explain
which files to hold after an installation error or an unexpected HTTP 503.

Run `python3 -B scripts/check-patches.py` to see the recorded project
case totals for this checkout. The summary shows continuations, refusals
and proposed edits separately from route samples and installed results.
For projects with synthetic route samples, it also shows how many of those
requests were tested on the target listener and how many it refused.

The [readiness report](../docs/patch-readiness.md) flags unresolved
supplemental checks even when the original project cases pass. Check
the project warning before packaging or deploying. For a pending project,
`--advisory` now shows the next review, from missing intervention cases to
the publisher and signed release checks. Six more projects
compare allowed requests with refusals in the HTTP/1 emulator, covering
origin checks, media preferences and URL handling.

Ten HTTP/1 projects add 40 examples for mail and document selection,
forms and settings. Check the [portal example](velocloud-orchestrator-operator-escalation-guard/)
before rollout. Even a disabled operator flag triggers the text rule.
Repeat listener checks after changing a project's cases.

Seven HTTP/1 projects add 28 examples for webhook fields, flow settings,
file operations, text encoding, virtual domains, board and task references,
and host ports. Try the [Starlette project](starlette-host-header-validation-guard/)
to compare valid and invalid ports on the same path. Repeat listener checks
with the new cases before deployment.

Seven more projects now compare ordinary requests with refusals. The
[ContextForge](contextforge-public-tool-ownership-guard/) and PrestaShop
examples cover field changes and a fixed shop selection. The remaining
examples check exports, external references, interface names and service
names. These 28 additional inputs retire earlier listener observations
for the affected projects. Confirm the application rules before enforcing
the examples.

Five revised HTTP/1 modules add 54 examples while preserving the original
requests. [WooCommerce](woocommerce-paid-option-surcharge-bypass-guard/)
and [GetPaid](getpaid-payment-bypass-via-fractional-quantity-guard/) check
integer-only quantities. [Mattermost](mattermost-board-channelid-permission-bypass-guard/)
distinguishes JSON keys from titles. [PostX](postx-xss-via-file-upload-guard/)
checks raw tags and [Next.js](next-js-websocket-url-guard/) checks literal
URL schemes. The emulator matched all 67 examples, with 42 continuations
and 25 refusals, and both trace variations. Keep these projects out of
publication and deployment until the application checks pass.
Earlier listener results do not apply to the revised modules.

[Batik](apache-batik-xml-base-origin-guard/) and
[DataStage](datastage-connector-url-guard/) now compare relative references
with absolute URLs in the emulator. Each project keeps its two original
cases and adds four new ones. Earlier listener checks cover only the
original cases.

[ContextForge](contextforge-upstream-authorization-header-guard/) now checks
two spellings of a restricted header and ordinary requests with and without
an unrelated header. Earlier listener results cover only the original cases.

[Measure a single project or the whole branch](README.md#check-the-branch)
with the installed Eden CLI. The check compares the starter SDK with this
checkout and tests clean copies. Add `--check-public` to detect a changed
public CLI, Sphinx image or project result before a listener check.
A full public check also verifies package templates and builds and inspects
the standalone modules. Their digests appear separately from CLI results.
The [index](INDEX.md) separates offline
results, the target listener and earlier image observations.
The checker also flags projects that exercise only continued traffic and
links to [ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals).
Private release examples carry these warnings and any release hold in
both the summary and the limitations. The full summary fits the Registry preview.
For 31 projects the index and release examples also flag refused
[route samples](../docs/verification/request-compatibility.md#route-samples).
Replay them separately with `scripts/measure-projects.py --route-samples`.
The [download walkthrough](README.md#download-a-runtime-by-version) shows
how to compare the exact Runtime by version UUID before a shadow install.
The [readiness report](../docs/patch-readiness.md#read-the-result) identifies
software declarations that need review, even when local tests passed.
Use `scripts/check-patches.py --cli` with the installed executable path
to compare its bytes with the CLI measured on this branch. The
[listener instructions](README.md#check-the-branch) also cover checking
the original Full OCI download with `--image`.
The [listener check](../proof/README.md#target-listener-observations) now
checks the received bytes, removals and both editor actions against the
reviewed cases. For editors it checks Content-Length and X-Test values
at the origin, including on unchanged requests. An earlier image cannot
supply a result for the target.
The [publication guide](../docs/epatch-batch-release.md#confirm-one-version)
explains how an independent reader collects the Registry version record
alongside the CLI download and receipt for a signed Runtime without Lean.

### 1.2.3

Five Airflow modules now accept semicolons in an ordinary run note while
retaining the checks on run IDs and configuration. The [route review](../docs/verification/request-compatibility.md)
lists the field and deployment checks still needed for the other projects.

### 1.2.2

Three HTTP/1 projects now check the declared JSON policy at its boundary.
The [report](../docs/case-studies/CVE_2026_126613.md) and
[MCP](../docs/case-studies/CVE_2026_63655.md) limits apply to small bodies.
The [message guard](../docs/case-studies/CVE_2026_126623.md) ignores quoted
punctuation when counting nested arrays and objects. Check the deployment
scope before use. Prior listener results stay with their original modules.

### 1.2.1 · [#21](https://github.com/eden-dev-inc/cve/pull/21)

The [PyJWT walkthrough](../docs/verify-pyjwt.md) checks the module with
the CLI on your path and the SDK from your branch. An optional offline
test checks valid tokens in five request locations with PyJWT 2.15.1.
The guide separates local checks, isolated listener results and the
evidence still required for a Tier 3 release.

### 1.2.0 · [#45](https://github.com/eden-dev-inc/cve/pull/45)

The [planner](../docs/epatch-batch-release.md#check-coverage-first) accepts
twelve later advisories by ID. Five HTTP/1 projects await qualification and
seven HTTP/3 entries stay held. Offline Runtime recovery checks the exact
project, source and SDK before verifying a qualified release. The original
300-entry batch, SDK and patch versions remain unchanged.

### 1.1.0

The [Log4j project](README.md#choose-block-or-sanitize) uses one HTTP/1
module for default Block and optional Sanitize. Its five cases require an
edit-capable CLI. The project index separates edit proposals from refusals
and preserves the earlier CLI and listener results. The Next.js header
edit remains held. The SDK and patch versions are unchanged.

### 1.0.1

Maintainers can [reconcile a signed HTTP/1 Runtime](../docs/epatch-batch-release.md#recover-a-signed-runtime-without-lean)
after losing a publication response. The offline check compares both signatures,
the immutable version and the entitled download before proposing a ledger update.
Patch versions, SDK pins and existing release holds stay unchanged.

### 1.0.0

The [walkthrough](README.md#check-your-tools) checks installed commands and the selected image.
The first kit contains 301 [local CLI projects](INDEX.md) and links to
11 standalone sources. Each module starts at `0.1.0`. The kit and the
[protocol SDK](README.md#which-sdk-do-these-modules-use) have independent
versions. Both the CLI and the offline producer require exact SDK bytes.

Both project generators include the full MIT patch notice in the source
`LICENSE` and in the README used by both archives. The SDK retains its
own license. [Rebuild instructions](README.md#rebuild-a-project) explain
how to preserve the existing executable.

All 305 HTTP/1 callbacks and seven HTTP/3 adapters use protocol imports.
All 11 standalone modules compiled with the expected ABI export and zero
imports. Nine modules passed 139 [isolated SDK controls](../proof/sdk-control-results.csv).

The [Tomcat module](tomcat-partial-put-path-guard/README.md) now checks
the upload path independently of the query. Seven query length guards
now use the SDK request target so the HTTP version cannot count toward
the final field's length. Three size guards now read the SDK header
index and compare complete content codings. The Serv-U guard now applies only to
POST requests with deflate. The catalogue adds 133 cases across 42 projects.

The [released CLI check](PREVIEW.md#local-cli-check) passed all 872
[local cases](../proof/local-encoding-2.41.1.csv) across 301 projects,
with 758 continuations and 114 refusals. 81 projects test both outcomes.
The [released Sphinx image](PREVIEW.md#released-sphinx-image) ran all 301
projects through 5,232 requests on isolated HTTP/1 listeners. Promotion
and direct installation each blocked 114 requests before the test origin.
The index distinguishes both decisions from continuation-only coverage.

The [isolated Service fixture](PREVIEW.md#service-fixture) checked all 301
projects through shadow, promotion, removal and direct installation. Tinyproxy
now exercises its length limit with supported connection options. The index
keeps these checks separate from the earlier image run.

On the earlier [private Sphinx 0.13 preview](PREVIEW.md), all 739
requests reached the origin once in shadow mode. Enforcement stopped all
44 expected refusals before the origin without worker errors. No build or
control grants a verification tier or publication approval.

A separate [signed PyJWT check](PREVIEW.md#test-a-signed-pyjwt-file)
confirmed the same five refusals under direct and promoted enforcement.
Removing the module restored all 20 baseline responses on the test listener.
