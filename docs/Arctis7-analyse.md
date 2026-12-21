# Battery gauge investigation

The [original lab notebook](archive/fr/Arctis7-analyse.md) covers multiple experimental designs. This summary separates their assumptions from the [later hardware results](Essais.md).

## Why the receiver tests stopped

A short PC connection changed the headset reading from 18% to 79%. Restarting or disabling the wireless receiver in Windows removed the USB device temporarily, but its white LED stayed solid during the observed test. The headset already reported 97%, so the test could not demonstrate recovery from a stale low reading.

## Startup and wake

Early models explored how the firmware could preserve an old estimate across sleep, process repeated stale readings, or update the indicator twice during startup. They also considered interrupted initialization, failed reads, disabled indicators and register preservation. A simulation could exercise these cases without establishing whether the real headset executed the proposed wake path at `0x12F7`.

The [V15 prototype](Verification-V15.md) changed seven regions. The later [v2 fix](Protocole-Flash-RX-et-Correctif.md) narrowed the change to the existing battery filter. Its version number starts a new sequence.

## Recovery evidence

Old Windows logs, GG manifests and reports of an Avnera device appearing after a fault could not establish recovery on this unit. The decisive observation came later, when a failed clientRun checksum left the bootloader reachable and the original block could be restored. Other failure modes remain untested.
