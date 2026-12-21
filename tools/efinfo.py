"""Lecture seule du conteneur Arctis 7 RX 1.19. Aucun accès matériel."""

import argparse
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


def report(file):
    try:
        digest, spans = inspect_ef(file)
    except (OSError, ValueError) as exc:
        print(f"Refus du fichier — {exc}", file=sys.stderr)
        return 2
    print("Profil RX 1038:12AE | V1.19 | 19 767 octets |", len(spans), "sections")
    print("SHA-256", digest)
    print(KNOWN.get(digest, "Image inconnue, même si le format est lisible"))
    print(
        "Lecture seule. Aucune conclusion sur la possibilité de flash ou de récupération."
    )
    return 0 if digest in KNOWN else 3


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file")
    sys.exit(report(p.parse_args().file))
