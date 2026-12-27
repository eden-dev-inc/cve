---
name: eden-sphinx-remediation
description: Review a current protocol SDK patch and verify its behavior on an authorized Sphinx test listener.
---

[Check your tools](../../projects/README.md#check-your-tools) and record `eden --version` before starting.
[Check the image archive](../../projects/README.md#check-the-branch) before comparing traffic. Record Block and Sanitize separately when both are available.

# Verify a scoped HTTP module

1. Select a module from the [project index](../../projects/INDEX.md).
   Confirm the affected application, route and protocol. Read the vendor
   advisory and module limitations. Stop for a hold or withdrawal.
2. Use the matching CLI, [protocol SDK](../../docs/sdk-catalogue.md) and Sphinx Full image.
   Read the patch version from the project manifest. Match the SDK, source, cases and artifact digests.
3. Follow [local testing](../eden-patch-quickstart/SKILL.md). Record the
   expected decisions. [For an editor](../../projects/README.md#choose-block-or-sanitize),
   check the original byte offsets and both action lists. Block is the default.
   Require one correctly framed delivery per accepted correction and zero
   deliveries on refusals. Keep HTTP/3 on the matching semantic producer.
4. Follow the [listener procedure](../../docs/sphinx-remediation.md) only
   with explicit authorization for that isolated test. Clear Service overrides,
   verify `eden --context sphinx doctor` and keep the chosen context on
   every Service command. Verify policy,
   revision, required evidence, empty patch list and baseline origin counts.
5. Start in shadow mode and compare decisions with origin activity.
   Wait for each counter change. Stop for missing decisions or worker errors.
   Require authorization before promotion. Confirm the enforced digest,
   expected responses and absence of origin hits for refusals.
6. Remove the test installation and verify the baseline. Preserve sanitized,
   exact-input observations and state the limits. Only independent signed
   receipts can support an evidence tier.

Do not bypass admission policy or publish a test build. Read
[release requirements](../../docs/epatch-standard.md) before distribution.
