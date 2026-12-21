# V15 offline prototype

**Do not flash V15.** The [v2 repair](Protocole-Flash-RX-et-Correctif.md) supersedes this experiment. The [original file checks](archive/fr/Verification-V15.md) established structural consistency only.

The input was `firmware-arctis-7-2018-rx-v1.19.0.ef`, GG product 272110254. The prototype contained 258,371 text bytes decoding to 19,767 contiguous bytes from 0x0000 through 0x4D36. All 23 section boundaries remained intact. The 22 headers after clientInit retained their lengths and header sums. The embedded version remained 1.19.

| Inclusive range | Changed bytes |
| --- | ---: |
| 0x12F7–0x1308 | 17 |
| 0x136C–0x1386 | 27 |
| 0x13AF–0x13B1 | 3 |
| 0x24EC–0x2558 | 96 |
| 0x2937–0x298C | 82 |
| 0x3390–0x33BB | 37 |
| 0x3F76 | 1 |
| **Total** | **263** |

- Vendor file SHA-256 — `9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e`
- V15 file SHA-256 — `3373565553630addfe7975034686c880c87bee0dea560990a6d02ddd5662ed0f`

The rotation instruction, flag behavior, relocated wake code and release of the startup lock after interruption remained unverified on hardware. No supported way to select V15 in GG was found.
