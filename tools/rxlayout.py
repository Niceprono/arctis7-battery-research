"""Arctis 7 2019. Analyse de fichier uniquement, aucune dépendance USB."""

from collections import defaultdict
from pathlib import Path
import hashlib
import sys


def hid_profile(desc):
    # Sous-ensemble strict des éléments courts du profil 12AE 1.19.
    page = rid = size = count = 0
    parents = []
    totals = defaultdict(int)
    pos = 0
    while pos < len(desc):
        tag = desc[pos]
        pos += 1
        n = (0, 1, 2, 4)[tag & 3]
        if tag == 254 or pos + n > len(desc):
            raise ValueError("Élément HID non pris en charge")
        v = int.from_bytes(desc[pos : pos + n], "little")
        pos += n
        t = tag & 252
        if t == 4:
            page = v
        elif t == 0x84:
            rid = v
        elif t == 0x74:
            size = v
        elif t == 0x94:
            count = v
        elif t == 0xA0:
            parents.append(page)
        elif t == 0xC0:
            if not parents:
                raise ValueError("Fin de collection inattendue")
            parents.pop()
        elif t in (0x80, 0x90, 0xB0):
            if not (parents and rid and size and count):
                raise ValueError("Rapport incomplet")
            totals[parents[0], rid, t] += size * count
        elif t not in (0x08, 0x14, 0x18, 0x24, 0x28):
            raise ValueError("Profil HID différent")
    if parents:
        raise ValueError("Collection incomplète")
    return {k: 1 + (v + 7) // 8 for k, v in totals.items()}


def check(file):
    path = Path(file)
    if path.suffix != ".ef":
        raise ValueError("Profil .ef requis")
    with path.open("rb") as f:
        raw = f.read(258372)
    if hashlib.sha256(raw).hexdigest() not in (
        "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e",
        "3373565553630addfe7975034686c880c87bee0dea560990a6d02ddd5662ed0f",
    ):
        raise ValueError("Fichier différent des deux images 12AE étudiées")
    data = bytes(int(row[:2], 16) for row in raw.splitlines())
    n = int.from_bytes(data[0x468C:0x468E], "little")
    if n != 128 or data[0x469D:0x46A1] != bytes.fromhex("38 10 ae 12"):
        raise ValueError("Profil RX inattendu")
    profile = hid_profile(data[0x4743 : 0x4743 + n])
    for (page, rid, t), length in sorted(profile.items()):
        print(
            f"{page:04X} ID {rid:02X}",
            {128: "Input", 144: "Output", 176: "Feature"}[t],
            length,
            "octets",
        )
    dll = Path(r"C:\Program Files\SteelSeries\GG\apps\engine\SSEdevice.dll")
    if (
        hashlib.sha256(dll.read_bytes()).hexdigest()
        != "6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5"
    ):
        raise ValueError("Version de SSEdevice.dll non étudiée")
    # Constats statiques pour la DLL identifiée, aucune requête à un appareil.
    initial, following = 64, 263
    actual = max(
        (v for (page, _, t), v in profile.items() if page == 0xFF00 and t == 176),
        default=0,
    )
    print("Profil 12AE du fichier, maximum Feature FF00", actual, "octets.")
    if actual != initial:
        raise ValueError("Taille différente du premier échange étudié")
    print("Analyse statique GG : première phase compatible en taille avec 64 octets.")
    print(
        "Phase suivante :",
        following,
        "octets sur la référence Avnera (VID 170D, PID dynamique).",
    )
    print("Aucune fragmentation visible dans le chemin HIDLib étudié.")
    print("0101 est le candidat RX de GG. Aucun descripteur de ce mode vérifié ici.")
    print("Transfert direct au 12AE exclu pour ce chemin. Aucune écriture.")
    return 3


def report(file):
    try:
        return check(file)
    except (OSError, ValueError) as e:
        print("Analyse impossible.", e)
        return 2


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Argument attendu : fichier .ef")
    sys.exit(report(sys.argv[1]))
