# Hardware test log

[Project overview](../README.md) · [Technical report](Protocole-Flash-RX-et-Correctif.md)

All results concern one Arctis 7 (2019) RX, revision `0119`, firmware `1.19.0.0`. Percentages are gauge readings. No independent cell voltage or capacity measurements were taken.

## Symptom and receiver tests

| Test | Observation | Interpretation |
| --- | --- | --- |
| Charge from a wall adapter with the headset off, then connect to PC | Red LED at 18%, then 79% | The USB host and power source changed together. |
| Normal restart with and without cable | Radio became active at 99% | The gauge was no longer stuck during this test. |
| Windows PnP restart with Engine running | Event 225, code 3010. Physical reconnection required. | Possible conflict with Engine. |
| PnP restart with GG closed | Back in about 0.5 seconds at 97% | Already connected on the first response. |
| Disable receiver for five seconds twice | USB absent for 5.63 and 5.59 seconds. White LED stayed solid during the second test. 97% before and after. | No demonstrated loss of radio or power. A stale low reading was unavailable for comparison. |

A [community workaround](https://www.reddit.com/r/steelseries/comments/j2gcxm/) suggests turning the headset on while still attached to the wall charger. This was not verified on the test unit.

## USB and EEPROM

- Windows reported `1038:12AE` as “SteelSeries Arctis 7 Bootloader”. The same name appears in the vendor image. The name alone does not identify the active mode.
- On `FF00:0001`, input/output/feature lengths were 64/0/64. A feature read returned nonzero data with report ID FF. No unsolicited input arrived in two five-second windows. On `FFC0:0001` the lengths were 20/20/0.
- After switching modes, `170D:0101` identified as Avnera AV6302 with lengths 257/0/263. The chip ID was `0x0D`, revision 3. A soft reset returned to `1038:12AE`.
- The eight-byte header matched `6a 00 95 5a 0d bc 60 bb`. Reads in 64-byte chunks succeeded. The backup matched the official image from `0x0000` through `0x4D1C`. The final two bytes were `74 8b`, representing 116 and its complement. The complete backup remains private.

## Write and recovery results

| Trial | Readback and behavior |
| --- | --- |
| First write without checksum compensation | All 4,096 bytes matched. The header and pairing data remained intact. After reset, the headset stayed in `170D:0101` with `0xF0E1=0xA5`. A successful readback alone did not guarantee startup. |
| Restore original block | All 4,096 bytes matched. The headset returned to `1038:12AE` with 64-byte feature reports. This demonstrated recovery from this particular failure. |
| v1 with checksum compensation | All 4,096 bytes matched. Audio and radio worked, but the LED stayed off at full charge. The filter skipped the LED update for readings above 100. |
| v2 with clamping | All 4,096 bytes matched. The header and pairing data remained intact. After USB disconnection, audio and radio worked and the LED blinked green. |

The 208,896 simulated transitions described in the technical report are software checks. They do not count as physical charge cycles.
