# Credit a model that wrote patch code

You can tell readers which models wrote or changed patch code. A publisher
signature covers the declaration in the packaged README. The author reports
the IDs. Readers still need to check the patch and its evidence.

## Decide what to include

If you're an agent writing patch code, add your public model ID once when
your harness confirms it and the author allows disclosure. Keep earlier
credits in order. Honor an opt-out. Leave your ID out if you only reviewed,
tested, packaged or documented the change.

Use the exact spelling and case. Skip unknown IDs. Never substitute the name
of an editor or agent harness, guess a revision, or publish a private endpoint,
prompt, account name or key. Omit the entire section when there are no credits.

## Create a standalone patch

[Check your tools](../projects/README.md#check-your-tools). Run
`eden patch init --help`. If it lists `--model`, repeat the flag for each
model. Replace the example IDs with public IDs you can confirm.

```sh
eden patch init my-patch --model Example-A --model Example-B:v2
```

For an existing author project, edit the source README before building.
Use this exact heading, notice, blank lines and one backtick-quoted ID per
line. Leave a blank line before any following section.

```markdown
## Models used to write this patch

Reported by the author.

- `Example-A`
- `Example-B:v2`
```

Each ID is 1–160 ASCII characters. Separate path components with `/`.
You may append one tag with `:` after the last component. Each component
and tag starts with a letter or digit and can also contain `_`, `.`, `+`
or `-` after the first character.

## Contribute to this catalogue

Check whether the generator in your checkout reads `generation_models`.
If it does, put the IDs in that field in the source `module.toml`, regenerate
the project using the [catalogue guide](sdk-catalogue.md) and check the
rendered README. Leave generated files under the generator's control.

If your checkout lacks that field, include the optional IDs in your
contribution notes only. Those notes stay outside the signed package.

## Check a release

Follow the [publishing guide](../skills/eden-patch-publish/SKILL.md).
Check the exact README before signing and compare the IDs in order wherever
the preview exposes `generation_models`. If you change the README, rebuild
and sign the new package. Leave signed archives and published versions intact.

To look up a credit, check `eden patch --help` for `search` and
`eden patch search --help` for `--model`. With a Registry that supports
the filter, sign in with `eden patch login` and run
`eden patch search --model Example-A`. Check the returned version's
`generation_models` for the exact ID. An unavailable filter tells you
nothing about who wrote a patch.
