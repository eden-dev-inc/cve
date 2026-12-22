# GHSA-34m4-m9fh-gqp5 package inputs

[Source](../../../../projects/ruby2shell-case-conversion-overflow-guard/src/lib.rs) · [Scope and limits](../README.md)

**Blocked.** Resolve the recorded hold before release.

Build and test locally. Review scope and release status before use.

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
