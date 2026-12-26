# Check a patch on a Sphinx listener

Use this procedure only on an authorized, isolated HTTP/1 test interlay.
[Check your CLI, SDK and Sphinx Full image](../projects/README.md#check-your-tools).
Use an approved build of each component. The catalogue has no release authority.

## Select a module

For editable text, use the [Block or Sanitize walkthrough](../projects/README.md#choose-block-or-sanitize).
It covers a dedicated plain-text route and the application bytes to verify.
The PyJWT example below preserves signed tokens and uses Block.

Open the [project index](../projects/INDEX.md), confirm the affected software
and read the advisory's limits. Read the version in the project manifest. Select the
existing project directory for the module you want to test. For an existing
`patches/patch.bin`, [retest or rebuild](../projects/README.md#rebuild-a-project).
Run the first build from the repository root.

```sh
project=projects/pyjwt-deeply-nested-token-header-guard
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
eden patch build "$project"
eden patch test "$project"
```

Verify that the CLI reports the full `sdk_sha256` in `patch.toml`, the
expected source and artifact, 20 matching decisions and `isolated_compatible`.
This project checks HTTP/1 request data. It cannot establish production
compatibility or determine an application's vulnerability status.

## Connect to the test Service

A [local build and test](#select-a-module) works without a Service or
Registry account. For a running listener use a compatible single-node
Linux AMD64 GNU Sphinx Full build, a direct cleartext HTTP/1 test interlay,
a counting origin and no conflicting native deployment.

Check the commands you need before starting. Stop if your signed
release or selected image lacks the required capabilities.

The [released image check](../projects/PREVIEW.md#released-sphinx-image)
used an already running test Service. Use an HTTPS management URL or
an explicit loopback HTTP address. For example, a CLI on the Service host
can use `http://127.0.0.1:8000` if that port is bound to loopback.
Keep the listener port separate from this management address.

```sh
eden patch install --help
eden interlay patch-policy get --help
eden patch promote --help
eden patch rollback --help
eden patch remove --help
```

**Already have a listener?** Use the authorized saved Service context for it
and skip startup. Replace `sphinx` below with the actual context. Clear
Service overrides in each shell before connecting. A URL override can
redirect the CLI away from the saved Service.

```sh
unset EDEN_CLI_SERVICE_URL EDEN_CLI_BEARER_TOKEN EDEN_CLI_ORGANIZATION
```

**Starting a managed instance?** Check `eden sphinx start --help` and
`eden sphinx login --help`. First start requires Docker Engine 28 or newer
on the local socket, an eligible online license and its owner-only runtime
file. Set `LICENSE_FILE` to that private file. Approve image download for
the same license with `eden login` if needed. The download grant does
not supply a runtime license.

```sh
eden sphinx start --license-file "$LICENSE_FILE" --listener-port 18080
```

To resume an installation created by this CLI, use `eden sphinx start` with
its saved settings. Check `eden sphinx status` for readiness, product and
engine versions, flavor and management URL. A reserved listener port
still needs an endpoint and interlay. Follow [test listener setup](https://eden.dev/docs/cyber/patch-authoring)
for a new organization or listener.

For an existing organization, set `ORG_ID` and `SERVICE_USER` to your
Service organization and user. Supply the password on standard input
from a private file or secret manager. Keep it out of the repository.

```sh
eden sphinx login --organization "$ORG_ID" --username "$SERVICE_USER" --password-stdin < "$PASSWORD_FILE"
```

The managed login saves the `sphinx` context by default. A different
context may stay active. Keep the explicit context on every Service
command. The policy read requires `READ`. Module changes require both
`CONFIGURE` and `PROMOTE`. Registry sign-in is a separate step for distribution.

## Check the test listener

Use an empty test interlay called `web`, an unused patch name and a
dedicated origin that counts requests. In your test shell, verify the
expected Service, organization, caller and interlay UUID. Check that
`availability` is `running`. A stopped listener lists saved revisions only.

```sh
INTERLAY=web
eden --context sphinx doctor
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Check the listener’s policy, revision, installed modules and required evidence.
If required, add `--evidence "$RECEIPT"` to install with the signed receipt
for the tested executable. Stop if the module is held, the service is incompatible or evidence
is missing. Establish a baseline with the project's synthetic controls and
verify one origin hit per request.

```sh
eden --context sphinx patch install "$INTERLAY" "$project" --name pyjwt --shadow
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Check the selected revision, mode, artifact digest and worker health. Repeat
the existing cases one at a time. Shadow mode should forward them while
the counters report the module's decisions. Wait for a matching decision
before proceeding. Stop on missing decisions, unexpected refusals or an
increase in worker errors. The [PyJWT listener check](../projects/PREVIEW.md#separate-pyjwt-listener-check)
shows how a burst can reach the origin while shadow observations are lost.

## Enforce and remove

Only with explicit authorization for that test interlay and the required
evidence, promote the installed module you checked in shadow mode.

```sh
eden --context sphinx patch promote "$INTERLAY" pyjwt
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Confirm the interlay revision advanced and the module entered enforcement
with the same executable digest. Check that continuations reach the origin
once and refusals never reach it. Stop on an unexpected result.

A slot with a previous revision can restore it using
`eden --context sphinx patch rollback "$INTERLAY" pyjwt --confirm`.
An initial install may have no prior revision. Removal discards the slot’s
rollback history. Select the shadow slot with `--shadow` if you stopped
before promotion. On `PATCH_REVISION_CONFLICT`, read the state again
before deciding what to do.

```sh
eden --context sphinx patch remove "$INTERLAY" pyjwt --confirm
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Confirm removal and repeat the baseline. Record the input digests, image
identity, counters, origin observations and removal check. Keep keys and
private data out of public reports. Installed verification and signed bundle
publication have [separate evidence requirements](epatch-standard.md).
