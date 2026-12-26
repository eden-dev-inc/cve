# PyJWT HTTP/1 measurements, 25–26 December 2026

These results apply only to the [measured checkout](https://github.com/eden-dev-inc/cve/tree/01261dcf3004938e1bad779306ebbb41d9b4eefa/projects/pyjwt-deeply-nested-token-header-guard).
Use the [walkthrough](../verify-pyjwt.md) on your branch. Save a new
report when inputs change. The following hashes identify the measured
files, without prescribing a CLI version for future builds.

| Input | SHA-256 |
| --- | --- |
| Rust source | `d7a0bc68e07f7742a0815a3f7e3898fca46907a762181bfd4155a4eb6cdd821b` |
| 20 supplied cases | `6b806afbb385fa194c4ff30d1a6d53237b28807403c36a79b72ee06286dcace7` |
| SDK archive, version 1.0.0 | `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c` |
| SDK manifest | `43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac` |
| CLI executable, signed branch build 2.42.3 | `b87556f99885af78d59a978e81fbd38730fdbd69ec632a4325aba96d5a0b79d2` |
| CLI executable, published build 2.41.1 | `14c421ae11adcda9f303f22ee7d3fae44ae436776ab718a5168e14bd2913ab93` |
| Private Sphinx Full 0.13.1 Linux AMD64 image ID | `b49be2dd3d0c15acc2608f1703a410232caffd2735e6a9b405ee32cd9f1fb21d` |
| Compiled module, 6,928 bytes | `2eb6b5d3682f2eb129280bbc5afa3ddde396eb1c41d607de1d36ae17c2066f29` |
| Emulator decisions | `fbc7413a99aa8a874fafca4bb13e9d44f312a74864e44e1d83bf01713c9a61ee` |
| Runtime, 14,848 bytes | `d12d26facf0fb03b584f5d6ad8f7e8184a508feabbb9758d53453ddd10a6fe2c` |

Both builds used the same executable on the same private image.
The listener ran in Block mode with no additional evidence required.
The [six phases](../verify-pyjwt.md#what-was-measured) were baseline,
shadow, promotion, removal, direct installation and removal.

| Observation | Requests | Result |
| --- | ---: | --- |
| Branch CLI, counting receiver | 120 | 110 deliveries with matching method, target and body, 10 enforced refusals, no worker errors |
| Published CLI, application receiver | 450 | 90 accepted tokens, 330 application rejections, 30 enforced refusals with zero application arrivals |
| Offline library check with the branch CLI | 15 | PyJWT 2.15.1 verified three signed tokens locally. The emulator continued all 15 placements. |

The two installed runs used isolated identities and an isolated Registry.
Neither establishes public availability, exploit reproduction, Lean
verification or Tier 3. Keep the separate signed lab comparison tied to
its own executable. For a production release, obtain independent evidence
using the [verification record](../tier-3-verification-record.md).
