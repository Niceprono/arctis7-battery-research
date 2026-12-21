"""Windows 11. Inventaire RX et lecture des descripteurs USB standard uniquement."""

import ctypes as c
import re
import struct
import subprocess
import sys
from pathlib import Path

TARGETS = {
    (0x1038, 0x12AE): "Arctis 7 RX",
    (0x170D, 0x0101): "Avnera RX générique, modèle non identifié",
}
HUB = "{f18a0e88-c30c-11d0-8815-00a0c906bed8}"


def query(k, h, op, port=0, setup=None):
    if op == 258 and not port and setup is None:
        n = 76
    elif op == 274 and port and setup is None:
        n = 4096
    elif op == 260 and port and setup and setup[0] in (1, 2, 3):
        kind, idx, lang, length = setup
        if not 0 < length <= 4096:
            raise ValueError("Longueur de descripteur")
        n = 12 + length
    else:
        raise ValueError("Opération interdite")
    buf = c.create_string_buffer(n)
    struct.pack_into("<I", buf, 0, port)
    if setup:
        struct.pack_into("<BBHHH", buf, 4, 0x80, 6, (kind << 8) | idx, lang, length)
    used = c.c_ulong()
    if not k.DeviceIoControl(h, 0x220000 + 4 * op, buf, n, buf, n, c.byref(used), None):
        raise c.WinError(c.get_last_error())
    return buf.raw[12 if setup else 0 : used.value]


def hid_name(k, dev):
    folder = c.create_unicode_buffer(1024)
    if not 0 < k.GetSystemDirectoryW(folder, 1024) < 1024:
        raise ValueError("Dossier Windows inaccessible")
    guid = "{4d1e55b2-f16f-11cf-88cb-001111000030}"
    data = subprocess.check_output(
        [
            str(Path(folder.value) / "pnputil.exe"),
            "/enum-interfaces",
            "/enabled",
            "/class",
            guid,
        ]
    ).decode("cp850")
    paths = re.findall(
        r"\\\\\?\\HID#VID_1038&PID_12AE&Col[0-9A-F]{2}#[^\r\n]+?\}", data, re.I
    )
    if len(paths) != 2:
        raise ValueError("Collections HID du 12AE absentes ou ambiguës")
    hid = c.WinDLL(str(Path(folder.value) / "hid.dll"), use_last_error=True)
    hid.HidD_GetAttributes.restype = c.c_ubyte
    hid.HidD_GetProductString.restype = c.c_ubyte
    names = set()
    for path in paths:
        handle = c.c_void_p(k.CreateFileW(path, 0, 3, None, 3, 0, None))
        if handle.value == c.c_void_p(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            attr = c.create_string_buffer(12)
            struct.pack_into("<I", attr, 0, 12)
            if not hid.HidD_GetAttributes(handle, attr) or attr.raw[4:10] != dev[8:14]:
                raise ValueError("Identité HID différente")
            name = c.create_unicode_buffer(128)
            if not hid.HidD_GetProductString(handle, name, c.sizeof(name)):
                raise c.WinError(c.get_last_error())
            names.add(name.value)
        finally:
            k.CloseHandle(handle)
    if len(names) != 1 or not all(names):
        raise ValueError("Noms HID incohérents")
    print("Produit via les deux collections HID Windows", repr(names.pop()))


def describe(k, h, i, base):
    def desc(kind, n, idx=0, lang=0):
        r = query(k, h, 260, i, (kind, idx, lang, n))
        if len(r) < 2 or r[1] != kind or r[0] > len(r):
            raise ValueError("Descripteur incomplet")
        return r

    dev = desc(1, 18)
    if dev != base:
        raise ValueError("Identité USB instable")
    print(
        "Descripteur appareil concordant, bcdDevice %04X"
        % int.from_bytes(dev[12:14], "little")
    )
    header = desc(2, 9)
    size = int.from_bytes(header[2:4], "little")
    config = desc(2, size)
    if len(config) != size or config[:9] != header:
        raise ValueError("Configuration instable")
    offset = 0
    classes = []
    while offset < size:
        length = config[offset]
        if length < 2 or offset + length > size:
            raise ValueError("Configuration invalide")
        if config[offset + 1] == 4 and length >= 9:
            classes.append("%02X" % config[offset + 5])
        offset += length
    print("Configuration", size, "octets, classes des interfaces", classes)
    if dev[8:14] == bytes.fromhex("38 10 ae 12 19 01"):
        hid_name(k, dev)
    elif dev[15]:
        langs = desc(3, 255)
        if langs[0] < 4:
            raise ValueError("Langue absente")
        name = desc(3, 255, dev[15], int.from_bytes(langs[2:4], "little"))
        print("Produit", repr(name[2 : name[0]].decode("utf-16-le")))
    if query(k, h, 274, i)[4:22] != base:
        raise ValueError("Appareil retiré pendant la lecture")


def main():
    if sys.platform != "win32":
        print("Windows requis")
        return 2
    k = c.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = c.c_void_p
    k.CreateFileW.argtypes = [
        c.c_wchar_p,
        c.c_uint,
        c.c_uint,
        c.c_void_p,
        c.c_uint,
        c.c_uint,
        c.c_void_p,
    ]
    folder = c.create_unicode_buffer(1024)
    if not 0 < k.GetSystemDirectoryW(folder, 1024) < 1024:
        return 2
    data = subprocess.check_output(
        [
            str(Path(folder.value) / "pnputil.exe"),
            "/enum-interfaces",
            "/enabled",
            "/class",
            HUB,
        ]
    ).decode("cp850")
    paths = re.findall(r"\\\\\?\\USB#[^\r\n]+?\}", data, re.I)
    if not paths:
        print("Aucun concentrateur accessible")
        return 2
    seen = set()
    errors = 0
    for path in paths:
        h = c.c_void_p(k.CreateFileW(path, 0, 3, None, 3, 0, None))
        if h.value == c.c_void_p(-1).value:
            errors += 1
            continue
        try:
            node = query(k, h, 258)
            if len(node) < 9:
                errors += 1
                continue
            for port in range(1, node[6] + 1):
                try:
                    d = query(k, h, 274, port)
                    if len(d) < 22 or d[4:6] != bytes([18, 1]):
                        continue
                    pair = struct.unpack_from("<HH", d, 12)
                    if pair not in TARGETS:
                        continue
                    seen.add(pair)
                    print("%04X:%04X" % pair, TARGETS[pair], "port", port)
                    describe(k, h, port, d[4:22])
                except (OSError, ValueError) as e:
                    print("Lecture incomplète", e)
                    errors += 1
        except OSError:
            errors += 1
        finally:
            k.CloseHandle(h)
    print(len(paths), "concentrateurs examinés, erreurs", errors)
    for pair in TARGETS:
        if pair not in seen:
            print("%04X:%04X" % pair, "non observé")
    return 2 if errors else 0 if seen else 1


if __name__ == "__main__":
    sys.exit(main())
