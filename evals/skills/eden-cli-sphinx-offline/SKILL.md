---
name: eden-cli-sphinx-offline
description: Interpret Eden CLI build output and Sphinx evaluation evidence for a pinned offline research task. Use when compiling a candidate or reporting what an offline check established.
---

Read the task's tools and profile. Use only the supplied offline operations. When CLI help is allowed, check eden --version and eden patch build --help. The provided SDK project and tools must match the stated target. Report mismatches and missing operations.

When the task exposes a prepared SDK project for compilation, use the exact build invocation in the task. The Eden form is eden patch build PROJECT --compile. Use a fresh output path for each invocation if directed. A successful compile produces an unsigned artifact. Record the operation, artifact digest and qualification when returned.

Run only the provided visible checks. Record which checks ran and the observed outcomes. Separate compilation, ABI inspection, behavior, proof verification and installation. A signed replay requires a matching signed bundle and independent trust inputs. A compilation alone supports only a build claim. Report an unavailable check as unavailable.

Stay offline. Leave credentials, signing, activation and publication to their respective operators outside the evaluation.
