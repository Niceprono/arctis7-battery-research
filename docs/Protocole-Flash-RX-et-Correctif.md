# Arctis 7 (2019) RX battery patch v2

[Overview](../README.md) · [Hardware test log](Essais.md) · [Research history](Research-history.md)

> [!WARNING]
> The only test unit was a headset RX `1038:12AE`, revision `0119`, firmware `1.19.0.0`. Writing EEPROM can leave the headset unusable. The recovery observed here covers one failure mode. Never apply these tools to the transmitter, another model or another firmware revision.

## 1. USB transport on the Avnera AV6302

The investigation compared USB observations with the I²C EEPROM path in SteelSeries GG's `SSEdevice.dll` 2.2.1.0, functions `0x3B30` and `0x20E0..0x3144`. The DLL SHA-256 was `6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5`.

### Mode changes

Both modes use HID collection `FF00:0001`. The feature report length changes when Windows enumerates the new device.

| Operation | Device | SET_FEATURE report, zero-padded | Observed result |
| --- | --- | --- | --- |
| Enter bootloader | `1038:12AE` | `FF 02 00 0A` to 64 bytes | `170D:0101` (Avnera AV6302) |
| Soft reset | `170D:0101` | `FF 02 00 05` to 263 bytes | Returns to `1038:12AE` with a valid image |

The bootloader reported input length 257, output length 0 and feature length 263. This explains why a 263-byte transfer would not fit the original 64-byte interface.

### Chip identification

Register and RAM access uses 263-byte feature reports with report ID `0xFF`.

- Read 1–8 bytes with `FF 0A 00 FD 04 00 00 05 81 <addr_lo> <addr_hi> <len> 00 03`. Check `resp[8:11] == [0x81, addr_lo, addr_hi]` and read `resp[11 : 11 + len]`.
- Write 1–8 volatile bytes with `FF <5+len_inner> 00 FF 04 00 00 <4+len> 00 <addr_lo> <addr_hi> <data...>`.

The table at `0x24E0..0x2588` maps chip ID (`0xF004`) and revision (`0xF002`) to register and buffer addresses. Only the **last row** was observed on this headset.

| `chip_id` | `chip_rev` | `reg_base` | `buf_addr` |
|---:|---:|---:|---:|
| `0x0C` | `0` or `1` | `0xC41B` | `0xC756` |
| `0x0C` | `2` | `0xC44A` | `0xC764` |
| `0x0C` | `3` | `0xC42D` | `0xD312` |
| `0x0D` | `2` | `0xC451` | `0xC771` |
| **`0x0D`** | **`3`** | **`0xB53A`** | **`0xBB5C`** |

### EEPROM geometry

The first two bytes of `firmware-arctis-7-2018-rx-v1.19.0.ef` are `6A 00`. They describe 65,536 bytes in 128-byte pages, with `addr_bytes=0` for 16-bit I²C addressing. Engine mode `0x02` uses no sector erase on the .ef path.

Observed immediately after switching modes:

```text
0xF0E1..0xF0E2 (pin mux) : a5 00
0xB53A (engine mode)     : 02
0xB543..+14 (cfg)        : 6a 00 5a 0d 00 00 01 00 00 80 00 00 00 00 00
```

Configuration used before reads and writes, following the DLL's .ef path:

`0xF0E1 = 0xA0`, `0xB53A = 0x02`, `0xB54E = 0x00000000`, `0xB547 = <IBH>(65536, 0, 128)`, `0xC0A7 = 0x00`.

### Transfers

For EEPROM reads, the tool sets `reg_base+1` to the 32-bit source address, `reg_base+5` to the 16-bit RAM address and `reg_base+7` to the 16-bit length, all little-endian. Operation `0x84` (`FF 07 00 FF 04 00 00 02 84`) copies data to RAM. Operation `0x81` retrieves it in eight-byte slices. The test unit supported 64-byte transfers.

The recorded write sequence for one 4 KiB block was:

1. Send 16 feature reports of 263 bytes each (`E4 00 <index 0..15> 00 00 00 01 <256 data bytes>`).
2. Set the same three registers to the target address `0x00002000`, buffer `0xBB5C` and length `0x1000`.
3. Start operation `0x03` with `FF 07 00 FF 04 00 00 02 03`.
4. Wait 1.5 seconds for I²C completion and verify every byte before the soft reset.

## 2. EEPROM layout and recovery

| EEPROM range | Contents | Comparison with the vendor image |
| --- | --- | --- |
| `0x0000..0x4D1C` | clientInit, clientRun, tables and USB enumeration data | Exact match |
| `0x4D1D..0x4D36` | Active macconfig | Private pairing data replaces the placeholder |
| `0xF401..0xF8C8` | EQ coefficients, 1,224 bytes | Outside the image |
| `0xFC00..0xFC16` | UserData, 23 bytes | Outside the image |
| `0xFFFE..0xFFFF` | Saved gauge and complement | `74 8b` (116 and 139) |

### Section checksum

In all 18 clientInit and clientRun sections examined across GG images for `arctis7`, `arctis_7_2018`, `arctis_1w`, `arctis_1x`, `arctis_7p`, `arctis_7x` and `secondary_fw_avnera`, the byte following `BC 60 BB` matched the following calculation. This shared format does not establish patch compatibility.

```python
section[3] == (sum(section[4:]) + 1) & 0xFF
patched[0x0D66] == (sum(patched[0x0D67 : 0x3FDF]) + 1) & 0xFF == 0x8D
```

### What recovery demonstrated

On the first trial the written block matched the intended bytes, but its sum no longer matched the checksum at `0x0D66`. After reset the headset remained accessible as `170D:0101` with `0xF0E1=0xA5`. Restoring the original block and verifying all 4,096 bytes brought back `1038:12AE`. This shows the bootloader could run despite that clientRun failure. It does not prove recovery after arbitrary corruption or power loss.

## 3. Why the reading stayed low

The [earlier prototypes](../research/) changed up to 263 bytes in seven regions. The v2 repair instead targets the battery filter at `0x24EC..0x2558`, entirely within block `0x2000..0x2FFF`.

### Original startup logic

```asm
0x24ec: MOV R0, [0xED6F]   ; first calculation after boot?
0x24ef: JZ  0x24fd         ; otherwise use the normal filter
0x24f1: MOV R0, [0xEDEC]
0x24f4: INC R0
0x24f5: MOV R1, [0xEDED]   ; zero for a valid saved reading
0x24f8: INC R1
0x24f9: OR  R0, R1         ; zero only if the previous word was 0xFFFF
0x24fa: JMP 0x2511         ; skip the measurement for a valid saved reading
```

When the firmware restores a valid reading such as 18%, it can discard the first new estimate and clear `ED6F`. With the charger disconnected (`EED7 == 0`), the normal filter then rejects increases.

### Why v1 lost the LED

The calculation at `0x23FA..0x24EC` can return values over 100. Above 3,750 mV while unplugged, `R5 = 50 + (V − 3750) / 7` with V in millivolts. At about 4.21 V this gives 116, consistent with the saved byte `0x74`. Above 4,180 mV while charging, the result can reach 150. Patch v1 skipped the LED update at `0xEE49` whenever R5 reached 101 or higher.

### v2 behavior and verification

1. Ignore 255 without changing memory or the first-reading flag. Clamp 101–254 to 100.
2. Accept the first valid estimate if `ED6F != 0`, `EDED != 0` or the previous reading exceeds 100.
3. While charging, accept equal or higher readings. While unplugged, accept decreases and increases of at least 15 points. Ignore smaller rises.
4. Update `0xEE49` to green (1) at 50 or above, yellow (3) at 20–49 or red (2) below 20. Clear `ED6F`. The instruction at `0x254A` preserves the region sum of `0xAE` and clientRun checksum of `0x8D`. The routine exits at `0x2558` with R0 cleared.

The offline audit used only existing clientRun opcodes, no stack operations, no backward jumps and no opcode `0x30`. Each carry-based branch immediately follows `CMP R0, R1`. All 208,896 modeled transitions matched the independent Python specification. Full-charge cases included previous readings of 116 and 18, a charging estimate of 150, and a sentinel of 255 followed by 116. Each ended at 100 with a green LED.

**Reference SHA-256 values for the 4 KiB blocks**

- `stock_block_2000.bin` — `5d1758bb1a5f99d8adae5b79a0a074e9726c01e51bae4a6f8f74aec552727cb4`
- `patched_block_2000.bin` (v2) — `ae59935345632172d2c6e0b55ea075fa68439d4b77a42ca5259d1e5b6419490a`

The [hardware test log](Essais.md) records successful readback, audio, wireless operation and a blinking green LED after unplugging.

## 4. Using the tools on the tested configuration

Close SteelSeries GG. Run from the repository root on Windows with Python 3.10 or later. Leave Python optimization disabled. The audit relies on assertions that `-O`, `-OO` or `PYTHONOPTIMIZE` can remove.

### Check the device and make a private backup

The first command lists devices. The next two temporarily switch USB mode and may interrupt audio. They do not write EEPROM. Stop if the device or firmware differs. Keep the original backup in a separate safe location before proceeding. Never publish the backup or raw traces.

```powershell
python tools/arctis7_rx_probe.py status
python tools/arctis7_rx_probe.py probe --trace
python tools/arctis7_rx_probe.py dump --out arctis7_rx_eeprom_64k.bin
```

### Audit offline

```powershell
python tools/arctis7_rx_patch_audit.py --dump arctis7_rx_eeprom_64k.bin --out-dir .
```

Compare both generated block hashes with the references in section 3. Stop on any mismatch or failed check.

### Optional write

This operation can permanently disable the headset. It requires interactive confirmation. Keep USB connected throughout the write and readback.

```powershell
python tools/arctis7_rx_flash_block.py flash
```

### Restore only to undo the change

This separate operation writes the original block back. It requires a reachable device and the intact original backup from the same headset.

```powershell
python tools/arctis7_rx_flash_block.py restore
```
