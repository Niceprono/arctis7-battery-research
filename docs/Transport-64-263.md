# Why a 64-byte interface led to 263-byte reports

The headset changes USB identity. Windows reports the following HID lengths in bytes, including the report ID.

| Mode | Collection | Input | Output | Feature |
| --- | --- | ---: | ---: | ---: |
| 1038:12AE | FF00:0001 | 64 | 0 | 64 |
| 1038:12AE | FFC0:0001 | 20 | 20 | 0 |
| 170D:0101 | FF00:0001 | 257 | 0 | 263 |

The [initial survey](archive/fr/Transport-64-263.md) saw only the first two rows. Neither the 18 local images nor the retained Windows logs established the bootloader descriptor. GG labeled 170D:0101 as avnera_rx and 170D:0100 as TX.

The offline rx-layout check returned code 3 for both the original and V15 files because a 263-byte report would exceed the advertised 64-byte feature length. The [later live probe](Essais.md) observed the third row. The [technical report](Protocole-Flash-RX-et-Correctif.md) documents the transition and return.
