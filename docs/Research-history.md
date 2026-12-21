# Research history

[Current fix](../README.md) · [Hardware results](Essais.md) · [Technical report](Protocole-Flash-RX-et-Correctif.md)

The early investigation explored several hypotheses before a working device test became available. The version numbers belong to two different experiments.

| Stage | Finding |
| --- | --- |
| [Wireless and startup investigation](Arctis7-analyse.md) | Restarting the Windows receiver did not demonstrate a radio power cycle or a gauge refresh. |
| [V3–V15 models](Verification-V15.md) | The simulations explored stale estimates and wake behavior. V15 remained an offline prototype. |
| [GG update path](Analyse-GG-12AE.md) | The desktop application delegated Avnera updates to a device library. |
| [Command handler](HandleAvneraCmd-12AE.md) | The library used a 263-byte buffer. The normal USB interface only supported 64 bytes. |
| [USB mode change](Transport-64-263.md) | The headset exposed larger reports after re-enumeration. |
| [v1 and v2 device tests](Essais.md) | The first filter missed high raw readings. The revised filter restored the green LED. |

## Reading the archive

The [original French lab notes](archive/fr/) preserve the evidence and open questions as recorded. They predate the final device tests. The scripts in [research](../research/) and older tools preserve their original identifiers and may require local files that are intentionally absent. Their version numbers do not indicate a newer release.

The [diagnostic patch](../patches/Avnera-RX-layout.patch) extends [Avnera Dongle Rescue](https://github.com/9acker/avnera-dongle-rescue) with `ef-info`, `rx-info`, `rx-check` and `rx-layout`. It was tested on an isolated CLI copy. The v2 tools are separate and do not require that patch.
