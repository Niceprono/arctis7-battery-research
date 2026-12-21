# HandleAvneraCmd findings

These offsets are specific to SSEdevice.dll 2.2.1.0. The [original investigation](archive/fr/HandleAvneraCmd-12AE.md) read the file without executing it.

- At `0xCC80`, HandleAvneraCmd dispatches eight internal selectors. These are distinct from HID report IDs.
- Selector 4 reaches `0x20E0`. The device search at `0x3B30` uses vendor ID 170D, a supplied product ID and HID page FF00.
- From `0x2290`, the parser distinguishes ef and ff suffixes and reads a hexadecimal byte per line. The S325 branches belong to another path.
- The ef path counts 4,096-byte groups and loops over 16 slots of 256 bytes. An indirect call at `0x2C8B` uses a 263-byte buffer.
- The candidate HIDLib path compares the report length with the [Windows HID capabilities](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidpi/ns-hidpi-_hidp_caps) before making the Windows call.

The buffer size raised a [transport question](Transport-64-263.md). A later live probe identified the USB mode that actually advertises that capacity.
