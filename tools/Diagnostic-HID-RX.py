"""Test HID du casque 12AE. Aucun rapport de sortie. Option de lecture standard ponctuelle."""

import time, sys
from pathlib import Path
from collections import Counter


import hid


def test(feature=False):
    found = hid.enumerate(0x1038, 0x12AE)
    if (
        len(found) != 2
        or {x["usage_page"] for x in found} != {0xFF00, 0xFFC0}
        or not all(
            x["release_number"] == 0x119
            and x["interface_number"] == 0
            and x["usage"] == 1
            for x in found
        )
    ):
        raise SystemExit("Profil 12AE 0119 absent ou ambigu.")
    dev = {}
    try:
        for x in found:
            page = x["usage_page"]
            d = hid.device()
            d.open_path(x["path"])
            dev[page] = d
            desc = bytes(d.get_report_descriptor())
            if not desc.startswith(bytes([6, page & 255, 255, 9, 1, 161, 1])):
                raise RuntimeError("Collection inattendue")
            if page == 0xFF00 and not all(
                bytes.fromhex(p) in desc for p in ("85 ff", "95 3e b1 02", "85 fd")
            ):
                raise RuntimeError("Rapports inattendus")
            print(f"{page:04X} ouverte, descripteur HID Windows de {len(desc)} octets.")

        def listen():
            reports = {page: Counter() for page in dev}
            end = time.monotonic() + 5
            while time.monotonic() < end:
                for page, d in dev.items():
                    r = d.read(64, 50)
                    if r:
                        reports[page][(r[0], len(r))] += 1
            for page, counts in reports.items():
                print(
                    f"{page:04X} entrées sur 5 s : {sum(counts.values())}", dict(counts)
                )

        listen()
        if feature:
            print(
                "FF00 : lecture standard unique du rapport Feature FF, taille déclarée 64."
            )
            try:
                data = bytes(dev[0xFF00].get_feature_report(0xFF, 64))
                print(
                    "Taille reçue",
                    len(data),
                    "identifiant conforme",
                    data[:1] == bytes([255]),
                    "charge utile non nulle",
                    any(data[1:]),
                )
            except (OSError, ValueError) as e:
                print("Lecture Feature non aboutie", e)
            listen()
    finally:
        for d in dev.values():
            d.close()


if __name__ == "__main__":
    test(sys.argv[1:] == ["--feature"])
