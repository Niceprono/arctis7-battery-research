# SteelSeries Arctis 7 (2019) fix for a blinking red light after charging

**Is your Arctis 7 power button still flashing red after hours on a wall charger?** If the battery percentage in SteelSeries GG stays low but the headset runs for hours, the battery indicator may be stuck. Try the [USB check](#check-the-symptom-first) before considering a firmware change.

On our test headset, the wireless reading jumped from **18% to 79%** after a brief USB connection to a PC. The original firmware can restore an old reading and reject higher estimates after the charger is disconnected.

> [!WARNING]
> **Experimental firmware modification.** Writing the wrong data or interrupting a write can brick the headset. Recovery worked after one specific failure. It is not guaranteed. Never use the RX patch on the wireless transmitter.

## Check the symptom first

1. After charging with the headset off, unplug it and turn it on. Record the power LED color and the percentage reported over wireless.
2. Briefly connect the headset itself to a PC with a USB data cable. Record the reading again.
3. Unplug it and check whether the higher reading persists.

A large, immediate jump suggests a stale estimate. If runtime is also short, this test cannot establish battery health. The patch changes the displayed estimate and LED behavior. It cannot restore lost battery capacity.

## Common questions

### Why is the battery level not updating after charging with the headset off?

The headset can miss the increase if it was switched off while charging. When you turn it on without the cable, the battery filter can treat the higher reading as a temporary fluctuation. The [firmware analysis](docs/Protocole-Flash-RX-et-Correctif.md#3-why-the-reading-stayed-low) explains why the old value can persist.

### Can I refresh the battery indicator without flashing firmware?

A brief USB connection between the headset and PC refreshed the reading on our unit. We could not confirm a wireless workaround by restarting the USB receiver. See the [receiver tests](docs/Essais.md#symptom-and-receiver-tests).

### Does a red LED mean my Arctis 7 is not charging?

The LED alone cannot distinguish a stale reading from a charging problem. If the headset shuts down soon after charging or only works while plugged in, this project has no verified fix for those symptoms.

## Hardware scope

| Device | Evidence |
| --- | --- |
| Arctis 7 (2019) **headset RX**, USB `1038:12AE`, revision `0119`, firmware `1.19.0.0` | One unit tested. All 4,096 bytes read back correctly. Wireless audio worked and the power LED blinked green with USB disconnected. |
| Arctis 7 **transmitter TX**, USB `1038:12AD` | Reports the headset reading. Never write the headset image to this device. |
| Other revisions, SteelSeries models or brands | The symptom check above may help. Tool and patch compatibility is unknown. Even a matching `170D:0101` bootloader ID is insufficient. |

The [hardware test log](docs/Essais.md) covers one headset. Repeated full wall-charge cycles after the fix have not been documented.

## How the fix works

Patch **v2** accepts the first valid estimate after startup. While unplugged, it accepts increases of at least 15 percentage points and filters smaller rebounds. It caps raw readings of 101–254 at 100 and ignores 255. The change occupies 109 bytes within a single 4 KiB EEPROM block.

- [Technical report and procedure](docs/Protocole-Flash-RX-et-Correctif.md) covers USB modes, the EEPROM layout, the battery filter and separate write and restore operations.
- [Hardware test log](docs/Essais.md) records what happened on the device, including a failed boot and recovery.
- [Research history](docs/Research-history.md) explains the earlier V15 prototype and why the version numbers differ.

## Tools

Use Windows with Python 3.10 or later. The three v2 tools use the standard library, including `ctypes`. Start from the repository root with the status check.

```powershell
python tools/arctis7_rx_probe.py status
```

| Tool | What it does |
| --- | --- |
| [HID diagnostics](tools/arctis7_rx_probe.py) | Lists devices. The separate probe and backup commands temporarily change USB mode and can interrupt audio. |
| [Offline audit](tools/arctis7_rx_patch_audit.py) | Checks a private EEPROM backup and generates the original and patched blocks without USB access. |
| [Block writer](tools/arctis7_rx_flash_block.py) | Writes or restores one block and verifies it by reading it back. Read the technical report before considering either operation. |

**Keep backups and raw logs private.** The EEPROM contains unique pairing data. If you report a result, include the model, firmware version, LED colors and readings. Leave out device addresses, dumps and traces.

## License

[MIT](LICENSE) © 2026 Niceprono. See [third-party notices](THIRD_PARTY_NOTICES.md) for Avnera Dongle Rescue. This independent project is unaffiliated with SteelSeries. No vendor firmware, pairing data or compiled binaries are distributed here.
