#!/usr/bin/env python3
"""HID diagnostics and EEPROM backup for SteelSeries Arctis 7 2019 RX.\n\nWindows, Python 3.10+, standard library and ctypes. Based on SSEdevice.dll\n2.2.1.0 (0x3B30 and 0x20E0..0x3144). No EEPROM writes or erases. The dump\ncommand writes to selected volatile RAM and registers to configure I2C reads."""

from __future__ import annotations

import argparse
import ctypes as c
import hashlib
import re
import struct
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

# USB and HID identifiers

RX_VID = 0x1038
RX_PID = 0x12AE
BL_VID = 0x170D
BL_PID = 0x0101

TARGET_PAGE = 0xFF00
TARGET_USAGE = 0x0001

HID_GUID_STR = "4d1e55b2-f16f-11cf-88cb-001111000030"
HIDP_STATUS_SUCCESS = 0x00110000

INVALID_HANDLE_VALUE = c.c_void_p(-1).value
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3

GG_PROCESS_NAMES = (
    "steelseriesgg.exe",
    "steelseriesengine.exe",
    "steelseriesggclient.exe",
)

OFFICIAL_EF_PATH = Path(
    r"C:\Program Files\SteelSeries\GG\apps\engine\firmware\272110254"
    r"\firmware-arctis-7-2018-rx-v1.19.0.ef"
)
OFFICIAL_EF_SHA256 = (
    "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e"
)
EXPECTED_HEADER_8 = bytes.fromhex("6a 00 95 5a 0d bc 60 bb")
MACCONFIG_START = 0x4D1D
MACCONFIG_END = 0x4D37

# Map (chip_id, chip_rev) to (reg_base, buf_addr) from SSEdevice.dll (0x24E0..0x2588)
CHIP_REG_TABLE: dict[tuple[int, int], tuple[int, int]] = {
    (0x0C, 0): (0xC41B, 0xC756),
    (0x0C, 1): (0xC41B, 0xC756),
    (0x0C, 2): (0xC44A, 0xC764),
    (0x0C, 3): (0xC42D, 0xD312),
    (0x0D, 2): (0xC451, 0xC771),
    (0x0D, 3): (0xB53A, 0xBB5C),
}

OP_WRITE_RAM = 0x00
OP_READ_RAM = 0x81
OP_EEPROM_TO_RAM = 0x84
# EEPROM write op 0x03 and report ID 0xE4 are intentionally absent.

ALT_RAM_BUF = 0xC060
CANARY_8 = b"\xAA\x55\xAA\x55\xAA\x55\xAA\x55"

if sys.platform != "win32":
    raise SystemExit("This tool requires Windows (hid.dll / cfgmgr32.dll).")

# Windows API bindings

_GUID_BYTES = (c.c_ubyte * 16).from_buffer_copy(uuid.UUID(HID_GUID_STR).bytes_le)

_cm = c.WinDLL("cfgmgr32.dll")
_cm.CM_Get_Device_Interface_List_SizeW.argtypes = [
    c.POINTER(c.c_ulong),
    c.c_void_p,
    c.c_wchar_p,
    c.c_ulong,
]
_cm.CM_Get_Device_Interface_List_SizeW.restype = c.c_ulong
_cm.CM_Get_Device_Interface_ListW.argtypes = [
    c.c_void_p,
    c.c_wchar_p,
    c.c_wchar_p,
    c.c_ulong,
    c.c_ulong,
]
_cm.CM_Get_Device_Interface_ListW.restype = c.c_ulong

_k32 = c.WinDLL("kernel32.dll", use_last_error=True)
_k32.CreateFileW.argtypes = [
    c.c_wchar_p,
    c.c_ulong,
    c.c_ulong,
    c.c_void_p,
    c.c_ulong,
    c.c_ulong,
    c.c_void_p,
]
_k32.CreateFileW.restype = c.c_void_p
_k32.CloseHandle.argtypes = [c.c_void_p]
_k32.CloseHandle.restype = c.c_int
_k32.CreateToolhelp32Snapshot.argtypes = [c.c_ulong, c.c_ulong]
_k32.CreateToolhelp32Snapshot.restype = c.c_void_p


class _PROCESSENTRY32W(c.Structure):
    _fields_ = [
        ("dwSize", c.c_ulong),
        ("cntUsage", c.c_ulong),
        ("th32ProcessID", c.c_ulong),
        ("th32DefaultHeapID", c.c_size_t),
        ("th32ModuleID", c.c_ulong),
        ("cntThreads", c.c_ulong),
        ("th32ParentProcessID", c.c_ulong),
        ("pcPriClassBase", c.c_long),
        ("dwFlags", c.c_ulong),
        ("szExeFile", c.c_wchar * 260),
    ]


_k32.Process32FirstW.argtypes = [c.c_void_p, c.POINTER(_PROCESSENTRY32W)]
_k32.Process32FirstW.restype = c.c_int
_k32.Process32NextW.argtypes = [c.c_void_p, c.POINTER(_PROCESSENTRY32W)]
_k32.Process32NextW.restype = c.c_int

_hid = c.WinDLL("hid.dll", use_last_error=True)
_hid.HidD_GetPreparsedData.argtypes = [c.c_void_p, c.POINTER(c.c_void_p)]
_hid.HidD_GetPreparsedData.restype = c.c_ubyte
_hid.HidD_FreePreparsedData.argtypes = [c.c_void_p]
_hid.HidD_FreePreparsedData.restype = c.c_ubyte
_hid.HidP_GetCaps.argtypes = [c.c_void_p, c.c_void_p]
_hid.HidP_GetCaps.restype = c.c_ulong
_hid.HidD_GetProductString.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong]
_hid.HidD_GetProductString.restype = c.c_ubyte
_hid.HidD_SetFeature.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong]
_hid.HidD_SetFeature.restype = c.c_ubyte
_hid.HidD_GetFeature.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong]
_hid.HidD_GetFeature.restype = c.c_ubyte


# Data model and utilities

@dataclass(frozen=True)
class HidCollection:
    vid: int
    pid: int
    page: int
    usage: int
    in_len: int
    out_len: int
    feat_len: int
    product: str
    path: str

    @property
    def vid_pid(self) -> str:
        return f"{self.vid:04X}:{self.pid:04X}"


def get_running_gg_processes() -> list[str]:
    """Return the names of running SteelSeries GG and Engine processes."""
    snap = _k32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snap is None or snap == INVALID_HANDLE_VALUE:
        raise c.WinError(c.get_last_error())
    found: set[str] = set()
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = c.sizeof(_PROCESSENTRY32W)
        if _k32.Process32FirstW(snap, c.byref(entry)):
            while True:
                low = entry.szExeFile.lower()
                if low in GG_PROCESS_NAMES or "steelseries" in low:
                    found.add(entry.szExeFile)
                if not _k32.Process32NextW(snap, c.byref(entry)):
                    break
    finally:
        _k32.CloseHandle(snap)
    return sorted(found, key=str.lower)


def ensure_gg_closed(allow_gg: bool) -> None:
    running = get_running_gg_processes()
    if running and not allow_gg:
        raise RuntimeError(
            "SteelSeries processes detected: "
            + ", ".join(running)
            + ". Exit SteelSeries GG completely before continuing "
            "(or use --allow-gg at your own risk)."
        )


def scan_hid() -> list[HidCollection]:
    """Enumerate all 1038:12AE and 170D:0101 HID collections."""
    size = c.c_ulong(0)
    rc = _cm.CM_Get_Device_Interface_List_SizeW(
        c.byref(size), c.byref(_GUID_BYTES), None, 0
    )
    if rc != 0:
        raise RuntimeError(f"CM_Get_Device_Interface_List_SizeW failed (code {rc}).")
    if size.value <= 1:
        return []
    buf = c.create_unicode_buffer(size.value)
    rc = _cm.CM_Get_Device_Interface_ListW(
        c.byref(_GUID_BYTES), None, buf, size.value, 0
    )
    if rc != 0:
        raise RuntimeError(f"CM_Get_Device_Interface_ListW failed (code {rc}).")

    raw_paths = buf[:].split("\0")
    results: list[HidCollection] = []
    pattern = re.compile(
        r"^\\\\\?\\HID#VID_(1038&PID_12AE|170D&PID_0101)(?:&|#)", re.I
    )
    for path in raw_paths:
        if not path:
            continue
        m = pattern.match(path)
        if not m:
            continue
        tag = m.group(1).upper()
        if tag == "1038&PID_12AE":
            vid, pid = RX_VID, RX_PID
        else:
            vid, pid = BL_VID, BL_PID

        handle = _k32.CreateFileW(
            path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None
        )
        if handle is None or handle == INVALID_HANDLE_VALUE:
            err = c.get_last_error()
            results.append(
                HidCollection(vid, pid, 0, 0, 0, 0, 0, f"<open error {err}>", path)
            )
            continue

        pp = c.c_void_p()
        try:
            if not _hid.HidD_GetPreparsedData(handle, c.byref(pp)):
                err = c.get_last_error()
                raise c.WinError(err)
            caps = (c.c_ushort * 32)()
            status = _hid.HidP_GetCaps(pp, c.byref(caps))
            if status != HIDP_STATUS_SUCCESS:
                raise RuntimeError(f"HidP_GetCaps returned 0x{status:08X}")
            usage, page, in_len, out_len, feat_len = caps[:5]

            prod_buf = c.create_unicode_buffer(128)
            if _hid.HidD_GetProductString(handle, prod_buf, c.sizeof(prod_buf)):
                product = prod_buf.value
            else:
                product = ""
            results.append(
                HidCollection(
                    vid, pid, page, usage, in_len, out_len, feat_len, product, path
                )
            )
        finally:
            if pp.value:
                _hid.HidD_FreePreparsedData(pp)
            _k32.CloseHandle(handle)

    results.sort(key=lambda r: (r.vid, r.pid, r.page, r.usage, r.path))
    return results


def find_collection(vid: int, pid: int, page: int = TARGET_PAGE, usage: int = TARGET_USAGE) -> list[HidCollection]:
    return [
        d
        for d in scan_hid()
        if d.vid == vid and d.pid == pid and d.page == page and d.usage == usage
    ]


def wait_for_collection(
    vid: int, pid: int, timeout: float, poll: float = 0.25
) -> HidCollection | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        matches = find_collection(vid, pid)
        if matches:
            return matches[0]
        time.sleep(poll)
    return None


def confirm_prompt(message: str, auto_yes: bool) -> None:
    if auto_yes:
        return
    ans = input(f"{message} [y/N] ").strip().lower()
    if ans not in ("o", "oui", "y", "yes"):
        raise SystemExit("Cancelled by user.")


def format_collections(items: list[HidCollection]) -> str:
    if not items:
        return "  (no 1038:12AE or 170D:0101 collections detected)"
    lines = []
    for d in items:
        prod = f"  product={d.product!r}" if d.product else ""
        lines.append(
            f"  {d.vid_pid}  {d.page:04X}:{d.usage:04X}  "
            f"Input={d.in_len}  Output={d.out_len}  Feature={d.feat_len}{prod}"
        )
    return "\n".join(lines)


# Feature report transport

class HidFeatureHandle:
    """Wrap HidD_SetFeature and HidD_GetFeature for one HID collection."""

    def __init__(self, col: HidCollection, trace: bool = False):
        self.col = col
        self.feat_len = col.feat_len
        self.trace = trace
        self.handle: int | None = None
        self._get_len_override: int | None = None

        access_modes = (GENERIC_READ | GENERIC_WRITE, 0)
        last_err = 0
        for access in access_modes:
            h = _k32.CreateFileW(
                col.path,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                0,
                None,
            )
            if h is not None and h != INVALID_HANDLE_VALUE:
                self.handle = h
                self.access = access
                break
            last_err = c.get_last_error()
        if self.handle is None:
            raise c.WinError(last_err)
        if self.feat_len <= 0:
            self.close()
            raise RuntimeError(
                f"Invalid FeatureReportByteLength ({self.feat_len}) on {col.vid_pid}."
            )

    def close(self) -> None:
        if self.handle is not None:
            _k32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self) -> HidFeatureHandle:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def set_feature(self, payload: bytes, retries: int = 3) -> None:
        if self.handle is None:
            raise RuntimeError("HID handle closed.")
        if len(payload) > self.feat_len:
            raise ValueError(
                f"Report too large ({len(payload)} bytes > Feature {self.feat_len} bytes)."
            )
        padded = payload + bytes(self.feat_len - len(payload))
        buf = c.create_string_buffer(padded, self.feat_len)
        if self.trace:
            shown = payload[:24].hex(" ")
            suffix = " ..." if len(payload) > 24 else ""
            print(f"  [TX len={self.feat_len}] {shown}{suffix}")
        last_err = 0
        for attempt in range(1, retries + 1):
            if _hid.HidD_SetFeature(self.handle, buf, self.feat_len):
                return
            last_err = c.get_last_error()
            if attempt < retries:
                time.sleep(0.05)
        raise OSError(
            last_err,
            f"HidD_SetFeature (len={self.feat_len}) failed after {retries} attempts "
            f"(code {last_err}).",
        )

    def get_feature(self, report_id: int = 0xFF) -> bytes:
        if self.handle is None:
            raise RuntimeError("HID handle closed.")
        lengths: list[int]
        if self._get_len_override is not None:
            lengths = [self._get_len_override]
        elif self.feat_len != 64:
            lengths = [self.feat_len, 64]
        else:
            lengths = [64]

        last_err = 0
        for length in lengths:
            buf = c.create_string_buffer(length)
            buf[0] = bytes([report_id])
            if _hid.HidD_GetFeature(self.handle, buf, length):
                data = buf.raw
                if self.feat_len != 64 and self._get_len_override is None:
                    self._get_len_override = length
                    if length != self.feat_len:
                        print(
                            f"  [INFO] GET_FEATURE succeeded with buffer size {length} bytes "
                            f"(instead of Feature={self.feat_len} bytes)."
                        )
                if self.trace:
                    print(f"  [RX len={length}] {data[:24].hex(' ')}")
                return data
            last_err = c.get_last_error()
        raise OSError(
            last_err,
            f"HidD_GetFeature (report=0x{report_id:02X}, attempts={lengths}) failed "
            f"(code {last_err}).",
        )


# Avnera protocol (read-only with a RAM and register allowlist)

class AvneraRxClient:
    """Read-only Avnera RX protocol implementation without op 0x03 or report 0xE4."""

    def __init__(self, dev: HidFeatureHandle, slow: float = 1.0):
        self.dev = dev
        self.slow = max(0.5, slow)
        self._writable_exact: dict[int, set[int]] = {}
        self._writable_ram_ranges: list[tuple[int, int]] = [
            (ALT_RAM_BUF, ALT_RAM_BUF + 7),
        ]

    def configure_whitelist(self, reg_base: int, buf_addr: int) -> None:
        """Allow only volatile registers needed for I2C reads."""
        self._writable_exact = {
            0xF0E1: {1},
            0xF0E2: {1},
            0xC0A7: {1},
            0xC542: {1},
            reg_base: {1},
            reg_base + 1: {4},
            reg_base + 5: {2},
            reg_base + 7: {2},
            reg_base + 0x0D: {7},
            reg_base + 0x14: {4},
        }
        self._writable_ram_ranges = [
            (buf_addr, buf_addr + 7),
            (ALT_RAM_BUF, ALT_RAM_BUF + 7),
        ]

    def _is_write_allowed(self, addr: int, length: int) -> bool:
        if length in self._writable_exact.get(addr, set()):
            return True
        for lo, hi in self._writable_ram_ranges:
            if lo <= addr and addr + length - 1 <= hi and 1 <= length <= 8:
                return True
        return False

    def read_ram(self, addr: int, n: int, delay: float = 0.02) -> bytes:
        """op 0x81 reads 1 to 8 bytes of RAM or register data."""
        if not 1 <= n <= 8:
            raise ValueError("read_ram accepts 1..8 bytes.")
        pkt = bytes([
            0xFF, 0x0A, 0x00, 0xFD, 0x04, 0x00, 0x00,
            0x05, OP_READ_RAM, addr & 0xFF, (addr >> 8) & 0xFF, n, 0x00, 0x03,
        ])
        self.dev.set_feature(pkt)
        time.sleep(delay * self.slow)
        resp = self.dev.get_feature(0xFF)
        if len(resp) < 11 + n:
            raise RuntimeError(
                f"Response too short ({len(resp)} bytes) for read at 0x{addr:04X}: "
                f"{resp[:24].hex(' ')}"
            )
        if resp[0] != 0xFF or resp[1] == 0x01:
            raise RuntimeError(
                f"Invalid response or error reading 0x{addr:04X}: "
                f"{resp[:24].hex(' ')}"
            )
        expected_echo = bytes([OP_READ_RAM, addr & 0xFF, (addr >> 8) & 0xFF])
        if resp[8:11] != expected_echo:
            raise RuntimeError(
                f"Unexpected echo header reading 0x{addr:04X} "
                f"(expected {expected_echo.hex(' ')}, received {resp[8:11].hex(' ')}) ; "
                f"raw frame[0:24]={resp[:24].hex(' ')}"
            )
        return resp[11 : 11 + n]

    def read_ram_range(self, addr: int, total: int, delay: float = 0.02) -> bytes:
        out = bytearray()
        for off in range(0, total, 8):
            chunk = min(8, total - off)
            out.extend(self.read_ram(addr + off, chunk, delay=delay))
        return bytes(out)

    def write_ram(self, addr: int, data: bytes, delay: float = 0.015) -> None:
        """op 0x00 writes only to explicitly allowed volatile addresses."""
        data = bytes(data)
        if not 1 <= len(data) <= 8:
            raise ValueError("write_ram accepts 1..8 bytes.")
        if not self._is_write_allowed(addr, len(data)):
            raise PermissionError(
                f"Write outside allowed range refused: addr=0x{addr:04X}, len={len(data)}"
            )
        inner = bytes([4 + len(data), OP_WRITE_RAM, addr & 0xFF, (addr >> 8) & 0xFF]) + data
        outer = 5 + len(inner)
        pkt = bytes([0xFF, outer, 0x00, 0xFF, 0x04, 0x00, 0x00]) + inner
        self.dev.set_feature(pkt)
        time.sleep(delay * self.slow)

    def trigger_eeprom_read(self, delay: float = 0.05) -> None:
        """op 0x84 starts a read from EEPROM or flash into RAM."""
        pkt = bytes([0xFF, 0x07, 0x00, 0xFF, 0x04, 0x00, 0x00, 0x02, OP_EEPROM_TO_RAM])
        self.dev.set_feature(pkt)
        time.sleep(delay * self.slow)

    def eeprom_read_block(
        self, reg_base: int, ram_addr: int, eeprom_addr: int, length: int
    ) -> bytes:
        """Configure and read length bytes from EEPROM through RAM."""
        if not 1 <= length <= 128:
            raise ValueError("Invalid transfer length (expected 1..128).")
        self.write_ram(reg_base + 1, struct.pack("<I", eeprom_addr))
        self.write_ram(reg_base + 5, struct.pack("<H", ram_addr))
        self.write_ram(reg_base + 7, struct.pack("<H", length))
        self.trigger_eeprom_read(delay=0.05)
        return self.read_ram_range(ram_addr, length, delay=0.015)

    def soft_reset(self) -> None:
        """FF 02 00 05 restarts the headset in 1038:12AE mode."""
        self.dev.set_feature(bytes([0xFF, 0x02, 0x00, 0x05]))


# Bootloader transitions

def enter_bootloader(settle: float, trace: bool) -> HidCollection:
    """Switch 1038:12AE to 170D:0101 with FF 02 00 0A."""
    bl_matches = find_collection(BL_VID, BL_PID)
    if bl_matches:
        print(f"Bootloader already active: {bl_matches[0].vid_pid} (Feature={bl_matches[0].feat_len} bytes)")
        return bl_matches[0]

    rx_matches = find_collection(RX_VID, RX_PID)
    if len(rx_matches) != 1:
        raise RuntimeError(
            f"Expected one 1038:12AE FF00:0001 collection, found {len(rx_matches)}."
        )
    rx = rx_matches[0]
    print(f"Sending mode switch FF 02 00 0A to {rx.vid_pid} (Feature={rx.feat_len} bytes)...")
    with HidFeatureHandle(rx, trace=trace) as handle:
        handle.set_feature(bytes([0xFF, 0x02, 0x00, 0x0A]))

    time.sleep(1.0)
    print("Waiting up to 20 seconds for 170D:0101 to enumerate...")
    bl = wait_for_collection(BL_VID, BL_PID, timeout=20.0)
    if bl is None:
        raise RuntimeError(
            "170D:0101 FF00:0001 did not appear within 20 seconds. "
            "Check the current state with the status command."
        )
    print(
        f"170D:0101 detected: FF00:0001  Input={bl.in_len}  Output={bl.out_len}  "
        f"Feature={bl.feat_len}  product={bl.product!r}"
    )
    if settle > 0:
        print(f"Waiting for device to settle ({settle:.1f} s)...")
        time.sleep(settle)
    return bl


def exit_bootloader_and_wait(client: AvneraRxClient) -> bool:
    print("Sending soft reset FF 02 00 05 to return to 1038:12AE...")
    client.soft_reset()
    time.sleep(0.5)
    rx = wait_for_collection(RX_VID, RX_PID, timeout=15.0)
    if rx is not None:
        print(f"OK: {rx.vid_pid} is back (Feature={rx.feat_len} bytes).")
        return True
    print("WARNING: 1038:12AE did not return within 15 seconds. Check the USB connection.")
    return False


def identify_chip(client: AvneraRxClient) -> tuple[int, int, int, int]:
    """Read chip_rev (0xF002) and chip_id (0xF004), returning (chip_id, chip_rev, reg_base, buf_addr)."""
    chip_rev = client.read_ram(0xF002, 1)[0]
    chip_id = client.read_ram(0xF004, 1)[0]
    print(f"Detected chip: chip_id=0x{chip_id:02X}, chip_rev=0x{chip_rev:02X}")
    key = (chip_id, chip_rev)
    if key not in CHIP_REG_TABLE:
        raise RuntimeError(
            f"Pair (chip_id=0x{chip_id:02X}, chip_rev=0x{chip_rev:02X}) missing "
            "from the SSEdevice.dll table."
        )
    reg_base, buf_addr = CHIP_REG_TABLE[key]
    print(f"Register mapping: reg_base=0x{reg_base:04X}, buf_addr=0x{buf_addr:04X}")
    return chip_id, chip_rev, reg_base, buf_addr


# Offline comparison with the official GG image

def load_official_ef() -> bytes | None:
    if not OFFICIAL_EF_PATH.is_file():
        return None
    raw = OFFICIAL_EF_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != OFFICIAL_EF_SHA256:
        print(f"[INFO] Local .ef SHA-256 differs from reference ({digest}).")
        return None
    return bytes(int(line[:2], 16) for line in raw.splitlines())


def compare_with_official_ef(dump_data: bytes, start_addr: int) -> None:
    ef = load_official_ef()
    if ef is None:
        print("[INFO] Official GG .ef missing or hash mismatch. Skipping comparison.")
        return
    if start_addr != 0:
        print("[INFO] Skipping full comparison because --start != 0.")
        return

    print("\n=== Comparison with firmware-arctis-7-2018-rx-v1.19.0.ef ===")
    compare_end = min(MACCONFIG_START, len(dump_data), len(ef))
    diffs = [i for i in range(compare_end) if dump_data[i] != ef[i]]
    print(f"Range 0x0000..0x{compare_end:04X} (before macconfig): {len(diffs)} differing byte(s)")
    for idx in diffs[:16]:
        print(f"  0x{idx:04X}: dump=0x{dump_data[idx]:02X}  ef=0x{ef[idx]:02X}")
    if len(diffs) > 16:
        print(f"  ... ({len(diffs) - 16} more differences)")

    if len(dump_data) >= MACCONFIG_END and len(ef) >= MACCONFIG_END:
        dump_mac = dump_data[MACCONFIG_START:MACCONFIG_END]
        ef_mac = ef[MACCONFIG_START:MACCONFIG_END]
        print(f"\nmacconfig section (0x{MACCONFIG_START:04X}..0x{MACCONFIG_END:04X}) :")
        print(f"  dump : {dump_mac.hex(' ')}")
        print(f"  .ef  : {ef_mac.hex(' ')}")
        print(f"  identical = {dump_mac == ef_mac}")

    tail_start = len(ef)
    if len(dump_data) > tail_start:
        print(f"\nRegion beyond the .ef (0x{tail_start:04X}..0x{len(dump_data):04X}) — regions containing bytes other than 00 or FF:")
        in_run = False
        run_start = 0
        regions: list[tuple[int, int]] = []
        for i in range(tail_start, len(dump_data)):
            interesting = dump_data[i] not in (0x00, 0xFF)
            if interesting and not in_run:
                run_start = i
                in_run = True
            elif not interesting and in_run:
                regions.append((run_start, i))
                in_run = False
        if in_run:
            regions.append((run_start, len(dump_data)))

        if not regions:
            print("  (all bytes are 0x00 or 0xFF)")
        else:
            for r0, r1 in regions[:40]:
                preview = dump_data[r0 : min(r1, r0 + 24)].hex(" ")
                suffix = " ..." if (r1 - r0) > 24 else ""
                print(f"  0x{r0:04X}..0x{r1:04X} ({r1 - r0} bytes): {preview}{suffix}")
            if len(regions) > 40:
                print(f"  ... ({len(regions) - 40} more regions)")


# Subcommands

def cmd_status(_args: argparse.Namespace) -> int:
    running = get_running_gg_processes()
    print(
        "SteelSeries GG / Engine : "
        + (", ".join(running) if running else "stopped")
    )
    items = scan_hid()
    print("Target HID collections (1038:12AE / 170D:0101):")
    print(format_collections(items))
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    ensure_gg_closed(args.allow_gg)
    if not find_collection(BL_VID, BL_PID):
        confirm_prompt(
            "The 1038:12AE headset will temporarily switch to bootloader mode "
            "170D:0101 (no EEPROM writes). Continue?",
            args.yes,
        )
    bl = enter_bootloader(settle=args.settle, trace=args.trace)
    with HidFeatureHandle(bl, trace=args.trace) as handle:
        client = AvneraRxClient(handle, slow=args.slow)
        try:
            chip_id, chip_rev, reg_base, _buf_addr = identify_chip(client)
            mux = client.read_ram(0xF0E1, 2)
            mode = client.read_ram(reg_base, 1)
            cfg = client.read_ram_range(reg_base + 9, 15)
            print(f"  0xF0E1..0xF0E2 (pin mux) : {mux.hex(' ')}")
            print(f"  0x{reg_base:04X} (engine mode)  : {mode.hex(' ')}")
            print(f"  0x{reg_base + 9:04X}..+14 (cfg)    : {cfg.hex(' ')}")
            print(
                f"PROBE OK — Feature={bl.feat_len} bytes, "
                f"chip=0x{chip_id:02X}/rev={chip_rev}"
            )
        finally:
            if not args.stay_in_bootloader:
                exit_bootloader_and_wait(client)
            else:
                print("(--stay-in-bootloader enabled, headset remains in 170D:0101)")
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    ensure_gg_closed(args.allow_gg)
    matches = find_collection(BL_VID, BL_PID)
    if not matches:
        print("No 170D:0101 FF00:0001 device found.")
        return 1
    with HidFeatureHandle(matches[0], trace=args.trace) as handle:
        client = AvneraRxClient(handle, slow=args.slow)
        ok = exit_bootloader_and_wait(client)
    return 0 if ok else 2


def cmd_dump(args: argparse.Namespace) -> int:
    ensure_gg_closed(args.allow_gg)
    if args.start < 0 or args.size <= 0 or args.start + args.size > 0x10000:
        raise ValueError("Invalid range (0 <= start, size > 0, start + size <= 65536).")

    out_path = Path(args.out).resolve()
    part_path = out_path.with_name(out_path.name + ".part")

    if not find_collection(BL_VID, BL_PID):
        confirm_prompt(
            f"The headset will switch to 170D:0101 to read {args.size} bytes "
            f"(from 0x{args.start:04X}) into {out_path.name} — no EEPROM writes. Continue?",
            args.yes,
        )

    bl = enter_bootloader(settle=args.settle, trace=args.trace)
    ef = load_official_ef()

    with HidFeatureHandle(bl, trace=args.trace) as handle:
        client = AvneraRxClient(handle, slow=args.slow)
        try:
            chip_id, chip_rev, reg_base, buf_addr = identify_chip(client)
            client.configure_whitelist(reg_base, buf_addr)

            # Configure I2C reads as in the SSEdevice.dll .ef path
            print("Configuring the I2C read engine in volatile RAM and registers...")
            if chip_id == 0x0C:
                client.write_ram(0xF0E2, bytes([0x0A]))
            else:
                client.write_ram(0xF0E1, bytes([0xA0]))

            client.write_ram(reg_base, bytes([2 if chip_rev in (2, 3) else 1]))
            client.write_ram(reg_base + 0x14, struct.pack("<I", 0))
            client.write_ram(reg_base + 0x0D, struct.pack("<IBH", 65536, 0, 128))
            if chip_rev >= 2:
                client.write_ram(0xC0A7, bytes([0x00]))
            else:
                client.write_ram(0xC542, bytes([0x03]))
            time.sleep(0.07 * client.slow)

            # Canary check (8 bytes at 0x0000)
            chosen_ram: int | None = None
            for candidate in (buf_addr, ALT_RAM_BUF):
                print(f"Canary check at 0x0000 via RAM 0x{candidate:04X}...")
                client.write_ram(candidate, CANARY_8)
                got = client.eeprom_read_block(reg_base, candidate, 0x0000, 8)
                print(f"  read    : {got.hex(' ')}")
                print(f"  expected: {EXPECTED_HEADER_8.hex(' ')}")
                if got == EXPECTED_HEADER_8:
                    chosen_ram = candidate
                    print(f"  -> OK! Verified RAM buffer: 0x{chosen_ram:04X}")
                    break
                if got == CANARY_8:
                    print("  -> Canary unchanged (no transfer from EEPROM to RAM).")
                else:
                    print("  -> Data differs from the official 1.19 header.")

            if chosen_ram is None:
                print(
                    "Canary check FAILED. Stopping before the full backup.",
                    file=sys.stderr,
                )
                return 2

            # Select 64-byte reads if verified against the .ef, otherwise 8 bytes
            block_size = 8
            if ef is not None and len(ef) >= 64:
                print("Testing 64-byte transfer at 0x0000...")
                got64 = client.eeprom_read_block(reg_base, chosen_ram, 0x0000, 64)
                if got64 == ef[:64]:
                    block_size = 64
                    print("  -> OK! Enabled 64-byte reads.")
                else:
                    print("  -> 64-byte mismatch. Falling back to 8-byte reads.")

            print(
                f"Reading 0x{args.start:04X}..0x{args.start + args.size:04X} "
                f"({args.size} bytes, block size {block_size} bytes)..."
            )
            t0 = time.monotonic()
            data = bytearray()
            next_report = 0
            for off in range(0, args.size, block_size):
                addr = args.start + off
                chunk_len = min(block_size, args.size - off)
                data.extend(
                    client.eeprom_read_block(reg_base, chosen_ram, addr, chunk_len)
                )
                if off >= next_report or off + chunk_len == args.size:
                    elapsed = time.monotonic() - t0
                    pct = 100.0 * len(data) / args.size
                    print(
                        f"  {len(data):5d}/{args.size} bytes ({pct:5.1f}%)  "
                        f"[{elapsed:5.1f} s]"
                    )
                    next_report += 4096

            out_path.parent.mkdir(parents=True, exist_ok=True)
            part_path.write_bytes(data)
            part_path.replace(out_path)
            sha = hashlib.sha256(data).hexdigest()
            print(f"\nBackup saved: {out_path}")
            print(f"Size: {len(data)} bytes")
            print(f"SHA-256         : {sha}")

            compare_with_official_ef(bytes(data), args.start)
            return 0
        finally:
            if not args.no_reset:
                exit_bootloader_and_wait(client)
            else:
                print("(--no-reset enabled, headset remains in 170D:0101)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HID diagnostics and EEPROM backup for Arctis 7 2019 RX without EEPROM writes."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show GG status and HID collections.")
    p_status.set_defaults(func=cmd_status)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--allow-gg", action="store_true", help="Allow SteelSeries GG to keep running.")
        p.add_argument("--trace", action="store_true", help="Print sent and received HID frames.")
        p.add_argument("--slow", type=float, default=1.0, help="Delay multiplier (default: 1.0).")
        p.add_argument(
            "--settle",
            type=float,
            default=2.0,
            help="Seconds to wait after 170D:0101 appears (default: 2.0).",
        )

    p_probe = sub.add_parser(
        "probe",
        help="Switch to 170D:0101, read chip_id and chip_rev, then return to 1038:12AE.",
    )
    add_common(p_probe)
    p_probe.add_argument("--yes", action="store_true", help="Skip confirmation.")
    p_probe.add_argument(
        "--stay-in-bootloader",
        action="store_true",
        help="Skip FF 02 00 05 after probing.",
    )
    p_probe.set_defaults(func=cmd_probe)

    p_dump = sub.add_parser(
        "dump",
        help="Back up 64 KiB of EEPROM and compare with the official .ef.",
    )
    add_common(p_dump)
    p_dump.add_argument(
        "--out",
        default="arctis7_rx_eeprom_64k.bin",
        help="Output file (default: arctis7_rx_eeprom_64k.bin).",
    )
    p_dump.add_argument("--start", type=lambda s: int(s, 0), default=0, help="Start address (default: 0).")
    p_dump.add_argument("--size", type=lambda s: int(s, 0), default=65536, help="Byte count (default: 65536).")
    p_dump.add_argument("--yes", action="store_true", help="Skip confirmation.")
    p_dump.add_argument(
        "--no-reset",
        action="store_true",
        help="Skip FF 02 00 05 after backup.",
    )
    p_dump.set_defaults(func=cmd_dump)

    p_reset = sub.add_parser("reset", help="Leave 170D:0101 mode using FF 02 00 05.")
    add_common(p_reset)
    p_reset.set_defaults(func=cmd_reset)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
