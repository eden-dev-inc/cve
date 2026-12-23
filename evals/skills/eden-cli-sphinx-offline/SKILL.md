---
name: eden-cli-sphinx-offline
description: Work with the local Eden HTTP/1.1 SDK profile for the selected Sphinx evaluation round.
---

Before freezing a round, the organizer checks the [CLI and SDK](../../../projects/README.md#check-your-tools) and records the actual versions. Keep those inputs fixed during the round.

Read `case/task.json` and `case/api.md`. Keep the supplied workspace, SDK and capability mask. Write only the callback and the scope note. Use the SDK request and message views for observations and the declared decision and edit APIs for effects. Import `eden_gateway_remediation::message::Availability` when matching parsed fields.

The reviewer uses the round’s Eden CLI with the protocol SDK pinned by `sdk_sha256` in `patch.toml`. Keep the starter’s patch version. The short commands are `eden patch build` and `eden patch test` from that project. The model has file tools only. Read the ordinary control in `vectors.json` and report which checks you could actually perform.

The local emulator checks complete HTTP/1.1 requests with continue or refuse outcomes. A clean read-only starter reports `isolated_compatible` and a null `tier`. Edit capability 15 is outside the isolated profile. Leave incomplete input, exact edits, proof verification and activation to independent reviewers. Never substitute refusal for a required edit. Keep all signing, Registry and Service operations outside the task.
