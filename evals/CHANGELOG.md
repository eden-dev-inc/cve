# Sphinx patch evaluations

## Unreleased · 0.1.0

Added a researcher-only [reporting skill](skills/eden-eval-reporting/SKILL.md) and [reporting standard](REPORTING.md). The suite exports checksummed trial records and metric coverage. Model input still contains only the two authoring skills. This scorer revision changes the plan digest. Use the original revision to reproduce earlier rounds.

Offline pilot with twelve native SDK tasks, two exact-edit policies, 99 evaluation groups, independent Tier 2 review and a full paired comparison. One shared prompt and two skills work across harnesses. Neutral calibration stays outside the study.

Added four pinned application images and eight build recipes. Researchers can validate inputs offline, prepare one control and check its local identity before reuse. Study plan digests now include the software input manifest. Earlier pilot results remain specific to their original study. [EDEN-4622](https://linear.app/edendev/issue/EDEN-4622) · [PR #15](https://github.com/eden-dev-inc/cve/pull/15)
