---
name: eden-eval-recordings
description: Collect, preserve, verify and replay private asciinema histories for Sphinx evaluations. Use for researcher handoff, restoration and interrupted Pi, Fireworks, generic or manual trials.
---

# Keep a replayable evaluation history

Work from the trusted `evals/` revision used for collection. Before freezing a study, [check the CLI and SDK](../../../projects/README.md#check-your-tools). Keep this skill and private histories out of participant inputs. Recovery needs no model calls.

## Evaluate a saved submission

After [setup](../../EVALUATE.md#one-time-operator-setup), use `python3 -IB evaluate.py --list` from `evals/`. Run `python3 -IB evaluate.py --case ID --patch FILE --out NEW_DIRECTORY` in the operator workspace. The command records the evaluation automatically. Start a separate console first for any earlier shell work. Keep the printed seal independently and retain the whole directory, including failed or partial trials. CVE preservation checks return 3 without a quality score.

For the [private notebook](../../EVALUATE.md#freeze-the-private-notebook), start a dedicated operator console before running `python3 -IB evaluate.py --freeze notebook --cases PRIVATE_DIRECTORY`. Retain the printed review digest separately before authoring. Only the task and SDK skill go to the author. Reuse the same frozen folder and append `--cases PRIVATE_DIRECTORY --review-sha256 SHA256` to each notebook evaluation. Keep the three frozen data files and freeze console alongside the histories. The receipt is for fictional controls only.

Use `python3 -IB evaluate.py --verify DIRECTORY --seal SHA256` before playing `DIRECTORY/consoles/evaluate/console.cast`. Verification recomputes reports without running the submission. It cannot recover a missing observation or qualify a binary for installation.

## Synthetic jobs

From the frozen kit, follow [the synthetic runbook](../../SYNTHETIC.md). Retain `plan.json`, `frozen.json`, private banks, batch seals, attempt folders, closure, observations, report and every console together. Retain the plan digest, checkpoints and final seal separately. Use `synthetic_grade.py verify` before playing the freeze, run, score or evaluate command under `consoles/`. Each `attempts/NNNN/terminal.cast` is a session activity recording. The command casts contain the recorded shell, and raw prompts and replies stay out of both. On exit 3 check the cause, preserve every started slot and resume only from the printed checkpoint. An unsealed start requires investigation.

## Before collection

- [Activate the pinned recorder](../../README.md#record-and-replay-a-trial). Use a fresh private location per replication. Automatic trial casts show progress only. Never enable raw input logging or capture provider traffic.
- For a command audit, start the [dedicated console](../../README.md#record-the-evaluation-shell) before the first shell command. Bind the public trial label to the registered study digest. Run commands separately for individual statuses. Keep secrets out of visible input and output. Pause with Ctrl-] at an idle prompt and wait for the marker before private work. Resume after output stops. Finish with `exit` and keep the printed receipt digest separately in the private run log.
- For Pi, retain `<study>.casts/`. For [Fireworks](../../FIREWORKS.md#inspect-retain-and-reproduce), retain the entire private run, including each model's history, registrations, probes, schedule, journals and start markers.
- For [generic collection](../../README.md#try-the-generic-adapter-locally), give all systems in the same replication one private `--recordings DIR`. Start `manual` before handoff. Pass its original digest and directory to `record`. Keep later measurements separate from the first generation.

For [comparative studies](../../COMPARATIVE.md), retain the panels, attempt files and recordings together. Check the saved plan digest and score seal with `comparative.py report` after moving the history. The attempt table locates each revision's `terminal.cast`. Preserve interrupted collections separately.

For [signed-in calibration](../../CALIBRATION.md), keep both printed digests separately. Collection captures its command, output and exit in `consoles/collection/console.cast`. Preserve the entire directory, including `attempts/NNN/terminal.cast` for each started session. Verify the seal with `calibrate.py report` on the original kit before replay. Report code 3 as an interrupted collection. Keep unsealed runs partial and never retry a started session.

## At handoff

1. Copy the [whole private history](../../README.md#keep-and-restore-a-private-history) to the authorized archive. Keep it for the lifetime of the run with the exact kit revision, SDK, round and independent review inputs. Exclude histories from Git, public reports, CI artifacts and uploads.
2. Verify the saved copy before cleanup. For Pi or Fireworks use `python3 -IB bench.py pi-report --history "$history" --round "$round" --sdk "$sdk" --out "$fresh"` and compare `"$history/study/report"` with `"$fresh"` using `diff -r`. For generic trials use `compare` or [`suite`](../../SUITE.md) with the archived plan, complete roster and `--recordings "$history"`.
3. Match the verified attempt by study, case, system when applicable and trial. Play `asciinema play -i 2 "$history/$case-$trial.cast"` for Pi or Fireworks and `asciinema play -i 2 "$history/$case-$system-$trial.cast"` for generic trials. A public report alone cannot verify playback.

4. For [console playback](../../README.md#verify-and-replay-a-console), also verify the restored `consoles/<trial>/console.cast` with `console.py verify`, the study digest and the separately saved receipt digest. Report omission markers and any gaps. Use `console.py identify` to distinguish older progress casts. Never claim earlier commands were recorded.

If verification fails, keep the original and investigate the missing or changed evidence before playback. Preserve interrupted files as partial, leave unstarted trials without casts and reconcile pending Fireworks calls before any new registration. Never reconstruct a cast from summary metrics or overwrite an earlier run.
