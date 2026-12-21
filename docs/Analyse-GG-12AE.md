# How SteelSeries GG identifies the headset

The [original static analysis](archive/fr/Analyse-GG-12AE.md) preceded the [USB tests](Essais.md). The following observations identify the software components involved.

| Source | Finding |
| --- | --- |
| GG database, `avnera_boot_devices` | The record pairs transmitter `1038:12AD` and headset `1038:12AE`. Both parameter fields are zero. This record omits intermediate USB states. |
| Product manifest `272110254` | The `arctis_7_2018_rx` folder contained one .ef file for version 1.19.0.0. No external image selector was established. |
| SteelSeriesEngine.exe 111.0.0.0 | Imports include DeviceLib_SendCommand and DeviceLib_SetSSERetCallbackForAvnera from SSEdevice.dll. |
| SSEdevice.dll 2.2.1.0 | DeviceLib_SendCommand calls DeviceLib::SendCommand, which reaches [HandleAvneraCmd](HandleAvneraCmd-12AE.md). |
| Diagnostic strings | The messages about erasing, writing blocks and running a CRC check belonged to FlashFirmwareFizz. They could not be attributed to the Avnera path. |
| Retained GG logs | Four RX version-read errors appeared. No complete firmware update was logged. |

The separate [Avnera Dongle Rescue device list](https://github.com/9acker/avnera-dongle-rescue/blob/main/docs/devices.md) concerns transmitter support. TX and RX images are not interchangeable.
