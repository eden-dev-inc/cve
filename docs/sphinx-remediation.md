# Check a patch on a Sphinx listener

Use this procedure only on an authorized, isolated HTTP/1 test interlay.
The examples use the Eden CLI 2.38.2 preview, Sphinx 0.13 preview and
Service 1.176.1. Verify the [SDK and Linux setup](../projects/README.md).
Use an approved build of each component. The catalogue has no release authority.

## Select a module

Open the [project index](../projects/INDEX.md), confirm the affected software
and read the advisory's limits. A new patch starts at `0.1.0`. Select the
existing project directory for the module you want to test. From the repository root,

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

## Check the test listener

Connect the CLI to the intended Service. Use an empty test interlay called
`web`, an unused patch name and a dedicated origin that counts requests.
Check the listener's policy, revision, installed modules and required evidence
first. Stop if the module is held, the service is incompatible or evidence
is missing. Establish a baseline with the project's synthetic controls and
verify one origin hit per request.

```sh
eden interlay patch-policy get web
eden patch install web "$project" --name pyjwt --shadow
eden interlay patch-policy get web
```

Check the selected revision, mode, artifact digest and worker health. Repeat
the existing cases one at a time. Shadow mode should forward them while
the counters report the module's decisions. Wait for a matching decision
before proceeding. Review unexpected refusals and any increase in worker
errors. See the [comparison procedure](../projects/PREVIEW.md).

## Enforce and remove

Only with explicit authorization for that test interlay and the required
evidence, promote the installed module you checked in shadow mode.

```sh
eden patch promote web pyjwt
eden interlay patch-policy get web
```

Confirm the interlay revision advanced and the module entered enforcement
with the same executable digest. Check that continuations reach the origin
once and refusals never reach it. Stop on an unexpected result.

```sh
eden patch remove web pyjwt --confirm
eden interlay patch-policy get web
```

Confirm removal and repeat the baseline. Record the input digests, image
identity, counters, origin observations and removal check. Keep keys and
private data out of public reports. Installed verification and signed bundle
publication have [separate evidence requirements](epatch-standard.md).
