"""Comparaison USB Arctis 7 RX / V15 sous Windows. Aucune fonction de flash."""

import json
import hashlib
from pathlib import Path
import re
import sys

KNOWN = {
    "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e": "GG RX 1.19 (référence locale)",
    "3373565553630addfe7975034686c880c87bee0dea560990a6d02ddd5662ed0f": "V15 expérimentale, non validée sur matériel",
}


def inspect_ef(path):
    path = Path(path)
    if path.suffix.lower() != ".ef" or not path.is_file():
        raise ValueError("Fichier .ef RX requis")
    with path.open("rb") as f:
        raw = f.read(400001)
    if len(raw) > 400000:
        raise ValueError("Fichier trop grand pour ce profil")
    data = bytearray()
    labels = {}
    for i, line in enumerate(raw.splitlines()):
        m = re.fullmatch(
            rb"([0-9A-Fa-f]{2}) // 0x([0-9a-fA-F]{4})(?: IMAGE:\s+([a-zA-Z0-9_]+)(?: .*)?)?",
            line,
        )
        if not m or int(m[2], 16) != i:
            raise ValueError(f"Format ou adresse incorrecte ligne {i + 1}")
        if m[3]:
            labels[i] = m[3].decode("ascii")
        data.append(int(m[1], 16))
    if len(data) != 19767 or len(labels) != 23 or labels.get(0) != "clientInit":
        raise ValueError("Taille ou sections incompatibles avec le profil RX 1.19")
    end = 5 + int.from_bytes(data[3:5], "little")
    if end != 0xD5F or labels.get(end) != "clientRun":
        raise ValueError("Limite clientInit incorrecte")
    spans = {"clientInit": (5, end)}
    while end < len(data):
        start = end
        name = labels.get(start)
        hdr = data[start : start + 4]
        if not name or name in spans or len(hdr) != 4 or sum(hdr) % 256 != 255:
            raise ValueError(f"En-tête incohérent à {start:04X}")
        end = start + 4 + int.from_bytes(hdr[1:3], "little")
        if end > len(data):
            raise ValueError("Section tronquée")
        spans[name] = (start + 4, end)
    if (
        len(spans) != 23
        or spans.get("clientRun") != (0xD63, 0x3FDF)
        or spans.get("USB_Enum_Data") != (0x4639, 0x47C3)
        or spans.get("version") != (0x4353, 0x43A6)
    ):
        raise ValueError("Disposition inattendue")
    if data[0x4695:0x4697] != b"\x12\x01" or data[0x469D:0x46A1] != bytes.fromhex(
        "38 10 ae 12"
    ):
        raise ValueError("Identifiant USB différent de 1038:12AE")
    if not data[0x4353:0x43A6].startswith(b"V1.19,client,"):
        raise ValueError("Version différente de 1.19")
    digest = hashlib.sha256(raw).hexdigest()
    return digest, spans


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

    return dev, config


def inventory(records):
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
                    records.append(describe(k, h, port, d[4:22]))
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


def checked(path, expected):
    digest, spans = inspect_ef(path)
    if digest != expected:
        raise ValueError("Empreinte inattendue pour " + path.name)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Fichier modifié pendant la lecture")
    return bytes(int(x[:2], 16) for x in raw.splitlines()), spans


def check(file):
    base = Path(r"C:\Program Files\SteelSeries\GG\apps\engine\firmware\272110254")
    m = json.loads((base / "version.json").read_text(encoding="utf-8-sig"))
    if (
        m.get("device_name") != "arctis_7_2018_rx"
        or m.get("firmware_version") != "1.19.0.0"
    ):
        raise ValueError("Manifeste GG différent du profil RX 1.19")
    ref, a = checked(
        base / "firmware-arctis-7-2018-rx-v1.19.0.ef",
        "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e",
    )
    v, b = checked(
        Path(file), "3373565553630addfe7975034686c880c87bee0dea560990a6d02ddd5662ed0f"
    )
    start, end = a["clientRun"]
    if a != b or v[:start] != ref[:start] or v[end:] != ref[end:]:
        raise ValueError("Différence hors clientRun")
    print(
        "GG RX 1.19 et V15 identifiés. Octets modifiés dans clientRun",
        sum(x != y for x, y in zip(ref, v)),
    )
    records = []
    if inventory(records) != 0 or len(records) != 1:
        raise ValueError("Casque absent, ambigu ou lecture incomplète")
    dev, config = records[0]
    if dev != v[0x4695:0x46A7] or config != v[0x4673:0x4695]:
        raise ValueError("Les descripteurs ne correspondent pas à la V15")
    print("Concordance USB des 18 octets appareil et 34 octets de configuration.")
    print(
        "La version déclarée ne distingue pas les deux images. Le contenu installé reste inconnu."
    )
    print("Installation non validée. Aucun transfert de firmware.")
    return 0


def report(file):
    try:
        return check(file)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("Contrôle interrompu.", exc)
        return 2


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("Un seul fichier .ef attendu.")
    candidate = (
        Path(sys.argv[1])
        if len(sys.argv) == 2
        else Path(__file__).with_name("Arctis7-12AE-V15-EXPERIMENTAL-NE-PAS-FLASHER.ef")
    )
    sys.exit(report(candidate))
