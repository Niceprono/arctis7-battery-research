"""Windows. Lecture des capacités HID exposées par Windows, sans rapport HID."""

import ctypes as c
import sys
import uuid
import re
import argparse
import time

GUID = (c.c_ubyte * 16).from_buffer_copy(
    uuid.UUID("4d1e55b2-f16f-11cf-88cb-001111000030").bytes_le
)
cm = c.WinDLL("cfgmgr32.dll")
k = c.WinDLL("kernel32.dll", use_last_error=True)
hid = c.WinDLL("hid.dll", use_last_error=True)
k.CreateFileW.argtypes = [
    c.c_wchar_p,
    c.c_ulong,
    c.c_ulong,
    c.c_void_p,
    c.c_ulong,
    c.c_ulong,
    c.c_void_p,
]
k.CreateFileW.restype = c.c_void_p
hid.HidD_GetPreparsedData.restype = c.c_ubyte
hid.HidD_FreePreparsedData.restype = c.c_ubyte
hid.HidP_GetCaps.restype = c.c_ulong


def scan():
    n = c.c_ulong()
    if cm.CM_Get_Device_Interface_List_SizeW(c.byref(n), c.byref(GUID), None, 0):
        raise RuntimeError("Inventaire HID indisponible")
    buf = c.create_unicode_buffer(n.value)
    if cm.CM_Get_Device_Interface_ListW(c.byref(GUID), None, buf, n.value, 0):
        raise RuntimeError("Inventaire HID modifié")
    rows = []
    for path in buf[:].split("\0"):
        match = re.match(
            r"^\\\\\?\\HID#VID_(1038&PID_12AE|170D&PID_0101)(?:&|#)", path, re.I
        )
        if not match:
            continue
        device = match[1].upper().replace("&PID_", ":")
        handle = c.c_void_p(k.CreateFileW(path, 0, 3, None, 3, 0, None))
        if handle.value == c.c_void_p(-1).value:
            raise c.WinError(c.get_last_error())
        pp = c.c_void_p()
        try:
            if not hid.HidD_GetPreparsedData(handle, c.byref(pp)):
                raise c.WinError(c.get_last_error())
            caps = (c.c_ushort * 32)()
            if hid.HidP_GetCaps(pp, c.byref(caps)) != 0x110000:
                raise RuntimeError("HIDP_CAPS indisponible")
            usage, page, inp, out, feature = caps[:5]
            rows.append((device, page, usage, inp, out, feature))
        finally:
            if pp.value:
                hid.HidD_FreePreparsedData(pp)
            k.CloseHandle(handle)
    return tuple(sorted(rows))


def show(rows):
    print(
        time.strftime("%H:%M:%S"),
        "Capacités HID Windows, identifiant de rapport inclus",
    )
    for dev, page, usage, i, o, f in rows:
        print(f"{dev} {page:04X}:{usage:04X}  Input {i}  Output {o}  Feature {f}")
    rx = [r for r in rows if r[:3] == ("170D:0101", 0xFF00, 1)]
    if not rx:
        print("Aucune collection 170D:0101 FF00:0001 observée. Capacité inconnue.")
    elif len(rx) != 1:
        print("Plusieurs collections Avnera candidates. Attribution impossible.")
    elif rx[0][-1] == 263:
        print(
            "Longueur compatible en taille uniquement. Modèle physique et protocole non confirmés."
        )
    else:
        print("La longueur maximale ne correspond pas aux 263 octets attendus.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", type=int, choices=range(1, 301), metavar="SECONDES")
    args = parser.parse_args()
    end = time.monotonic() + (args.watch or 0)
    last = None
    while True:
        try:
            rows = scan()
            if rows != last:
                show(rows)
            last = rows
        except (OSError, RuntimeError) as exc:
            if not args.watch:
                raise
            if last != "error":
                print("Lecture indisponible", exc)
            last = "error"
        if time.monotonic() >= end:
            break
        time.sleep(0.25)


if __name__ == "__main__":
    main()
