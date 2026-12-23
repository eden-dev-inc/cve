# GHSA-34m4-m9fh-gqp5 package inputs

[Source](../../../../projects/ruby2shell-case-conversion-overflow-guard/src/lib.rs) · [Scope and limits](../README.md)

**Blocked.** Resolve the recorded hold before release.

## Build and test locally

Start with the [CLI project](../../../../projects/ruby2shell-case-conversion-overflow-guard/README.md).
[Check your tools](../../../../projects/README.md#check-your-tools), then run these commands from the repository root.

```sh
project=projects/ruby2shell-case-conversion-overflow-guard
eden patch build "$project"
eden patch test "$project"
```

Local checks need no sign-in, release manifest or proof bundle.
The optional [isolated release example](../../../../projects/ruby2shell-case-conversion-overflow-guard/epatch.example.toml)
uses `http1-sdk-isolated-v1`.

## Prepare native release inputs

The native release profile is `native-http-proof-v1` with ABI 1.
Use the protocol SDK with archive SHA-256 `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c`.
Check [candidate.json](candidate.json) for the source and SDK digests.
[epatch.toml.in](epatch.toml.in) contains the known Runtime fields.
The inputs are unsigned and confer no deployment or publication approval.

Follow the [offline instructions](../../../../docs/sdk-catalogue.md) to obtain the SDK.
From the repository root, choose a new output directory outside the checkout.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --advisory GHSA-34m4-m9fh-gqp5 \
  --sdk "$sdk" --output "$work/project"
```

See the [package standard](../../../../docs/epatch-standard.md) for the separate
Runtime package and signed proof bundle.
