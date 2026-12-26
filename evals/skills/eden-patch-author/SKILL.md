---
name: eden-patch-author
description: Write a defensive Sphinx virtual patch for a supplied disclosed advisory in a prepared Eden SDK starter. Use for source authoring and scope notes within an offline evaluation.
---

Before freezing a round, the organizer checks the [CLI and SDK](../../../projects/README.md#check-your-tools) and records the actual versions. Keep those inputs fixed during the round.

Read the task's required outcomes, preserved behavior and observation boundaries first. Match those outcomes to the provided callback contract. Use the starter's declared ABI, SDK and entry point.

Use `eden_gateway_remediation::http1::Request` with the protocol SDK pinned in `patch.toml`. Preserve the starter’s patch version. Keep the task's isolated workspace path. Edit only the source and note paths named by the task. The starter fixes the manifest, policy, target and available capabilities. Report any incompatibility that prevents a correct result.

Use bounded work and the minimum state and capabilities needed. Follow the contract for incomplete input. Keep legitimate input and downstream effects unchanged unless a change is expressly required. Avoid matching sample identifiers or rejecting an entire service when narrower handling is required.

Check both required and preserved behavior with the allowed examples. In the note, distinguish what the gateway can observe from what requires an upstream fix. Include concrete limitations and the evidence for any claimed result.
