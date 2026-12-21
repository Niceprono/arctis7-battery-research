#!/usr/bin/env python3
"""Flash/restauration/vérification ciblée du SEUL bloc 0x2000..0x2FFF — Arctis 7 2019 (RX).

SÉCURITÉ MATÉRIELLE :
  - Adresse cible figée à 0x2000, longueur figée à 4096 octets.
  - Les zones 0x0000..0x1FFF (clientInit / en-tête de boot) et 0x3000..0xFFFF
    (USB_Enum_Data 1038:12AE, macconfig, EQ, UserData) ne sont JAMAIS écrites.
  - Vérifie que le bloc patché préserve la somme 8 bits de clientRun (0x0D66 = 0x8D).
  - Relecture intégrale et contrôle octet par octet avant le soft-reset FF 02 00 05.
  - En cas d'échec post-écriture, pas de soft-reset : le casque reste en 170D:0101.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

import arctis7_rx_probe as probe  # noqa: E402

TARGET_ADDR = 0x2000
TARGET_LEN = 4096
PATCH_REL_START = 0x04EC
PATCH_REL_END = 0x0559  # exclusif -> correspond à 0x24EC..0x2559

EXPECTED_CHIP_ID = 0x0D
EXPECTED_CHIP_REV = 0x03
EXPECTED_REG_BASE = 0xB53A
EXPECTED_BUF_ADDR = 0xBB5C


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_verified_blocks(
    dump_path: Path, stock_path: Path, patched_path: Path
) -> tuple[bytes, bytes, bytes]:
    """Charge et vérifie le dump complet, le bloc stock et le bloc patché."""
    full_dump = dump_path.read_bytes()
    if len(full_dump) != 65536:
        raise RuntimeError(f"Dump {dump_path.name} invalide (taille {len(full_dump)} != 65536).")
    if full_dump[:8] != probe.EXPECTED_HEADER_8:
        raise RuntimeError("En-tête de boot 0x0000..0x0007 inattendu dans le dump.")

    stock_blk = stock_path.read_bytes()
    expected_stock = full_dump[TARGET_ADDR : TARGET_ADDR + TARGET_LEN]
    if len(stock_blk) != TARGET_LEN or stock_blk != expected_stock:
        raise RuntimeError(f"{stock_path.name} ne correspond pas exactement au dump complet.")

    patched_blk = patched_path.read_bytes()
    if len(patched_blk) != TARGET_LEN:
        raise RuntimeError(f"{patched_path.name} n'a pas une taille de 4096 octets.")
    if (
        patched_blk[:PATCH_REL_START] != stock_blk[:PATCH_REL_START]
        or patched_blk[PATCH_REL_END:] != stock_blk[PATCH_REL_END:]
    ):
        raise RuntimeError(f"{patched_path.name} modifie des octets hors de 0x24EC..0x2558 !")
    if patched_blk[PATCH_REL_START:PATCH_REL_END] == stock_blk[PATCH_REL_START:PATCH_REL_END]:
        raise RuntimeError(f"{patched_path.name} est identique au bloc stock.")
    if (sum(patched_blk) & 0xFF) != (sum(stock_blk) & 0xFF):
        raise RuntimeError(
            "La somme modulo 256 du bloc patché diffère du stock "
            "(le checksum clientRun 0x0D66 serait invalidé)."
        )

    macconfig = full_dump[probe.MACCONFIG_START : probe.MACCONFIG_END]
    return stock_blk, patched_blk, macconfig


def setup_i2c_engine(client: probe.AvneraRxClient) -> None:
    """Vérifie le matériel exact puis configure le moteur I2C comme SSEdevice.dll."""
    chip_id, chip_rev, reg_base, buf_addr = probe.identify_chip(client)
    if (chip_id, chip_rev, reg_base, buf_addr) != (
        EXPECTED_CHIP_ID,
        EXPECTED_CHIP_REV,
        EXPECTED_REG_BASE,
        EXPECTED_BUF_ADDR,
    ):
        raise RuntimeError(
            "Matériel différent de la référence vérifiée "
            f"(attendu 0x0D/3/0xB53A/0xBB5C, reçu 0x{chip_id:02X}/{chip_rev}/0x{reg_base:04X}/0x{buf_addr:04X})."
        )
    client.configure_whitelist(reg_base, buf_addr)
    client.write_ram(0xF0E1, bytes([0xA0]))
    client.write_ram(reg_base, bytes([0x02]))
    client.write_ram(reg_base + 0x14, struct.pack("<I", 0))
    client.write_ram(reg_base + 0x0D, struct.pack("<IBH", 65536, 0, 128))
    client.write_ram(0xC0A7, bytes([0x00]))
    time.sleep(0.07 * client.slow)


def read_full_block_2000(client: probe.AvneraRxClient) -> bytes:
    out = bytearray()
    for off in range(0, TARGET_LEN, 64):
        out.extend(
            client.eeprom_read_block(
                EXPECTED_REG_BASE, EXPECTED_BUF_ADDR, TARGET_ADDR + off, 64
            )
        )
    return bytes(out)


def write_block_2000(
    handle: probe.HidFeatureHandle, client: probe.AvneraRxClient, block: bytes
) -> None:
    """Écrit exclusivement le bloc 0x2000..0x2FFF via la séquence exacte de SSEdevice.dll."""
    if len(block) != TARGET_LEN:
        raise ValueError(f"Longueur invalide : {len(block)} != {TARGET_LEN}")
    if handle.feat_len != 263:
        raise RuntimeError(f"FeatureReportByteLength inattendu : {handle.feat_len} != 263")

    time.sleep(1.0 * client.slow)
    for idx in range(16):
        chunk = block[idx * 256 : (idx + 1) * 256]
        pkt = bytes([0xE4, 0x00, idx, 0x00, 0x00, 0x00, 0x01]) + chunk
        assert len(pkt) == 263
        handle.set_feature(pkt)
        time.sleep(0.01 * client.slow)

    # Registres cible figés sur 0x2000 (4096 o) -> 0xBB5C
    client.write_ram(EXPECTED_REG_BASE + 1, struct.pack("<I", TARGET_ADDR), delay=0.02)
    client.write_ram(EXPECTED_REG_BASE + 5, struct.pack("<H", EXPECTED_BUF_ADDR), delay=0.01)
    client.write_ram(EXPECTED_REG_BASE + 7, struct.pack("<H", TARGET_LEN), delay=0.01)

    # Déclenchement op 0x03 (RAM -> EEPROM)
    trigger_pkt = bytes([0xFF, 0x07, 0x00, 0xFF, 0x04, 0x00, 0x00, 0x02, 0x03])
    handle.set_feature(trigger_pkt)
    time.sleep(1.5 * client.slow)


def require_confirmation(action: str, confirm_arg: str | None) -> None:
    if confirm_arg == "FLASHER":
        return
    if confirm_arg is not None:
        raise SystemExit("Confirmation refusée : utiliser --confirm FLASHER.")
    ans = input(
        f"CONFIRMATION ({action} du seul bloc 0x2000..0x2FFF). Tape FLASHER pour continuer : "
    ).strip()
    if ans != "FLASHER":
        raise SystemExit("Annulé par l'utilisateur.")


def run_verify(args: argparse.Namespace) -> int:
    probe.ensure_gg_closed(args.allow_gg)
    stock_blk, patched_blk, expected_mac = load_verified_blocks(
        Path(args.dump), Path(args.stock), Path(args.patched)
    )

    bl = probe.enter_bootloader(settle=args.settle, trace=args.trace)
    with probe.HidFeatureHandle(bl, trace=args.trace) as handle:
        client = probe.AvneraRxClient(handle, slow=args.slow)
        try:
            setup_i2c_engine(client)
            hdr = client.eeprom_read_block(EXPECTED_REG_BASE, EXPECTED_BUF_ADDR, 0x0000, 8)
            mac = client.eeprom_read_block(
                EXPECTED_REG_BASE,
                EXPECTED_BUF_ADDR,
                probe.MACCONFIG_START,
                probe.MACCONFIG_END - probe.MACCONFIG_START,
            )
            live = read_full_block_2000(client)
            if live == stock_blk:
                state = "STOCK"
            elif live == patched_blk:
                state = "PATCHED"
            else:
                state = "OTHER"
            print(f"État bloc 0x2000..0x2FFF : {state} (SHA-256={sha256_bytes(live)})")
            print(f"En-tête boot 0x0000..0x0007 : {'OK' if hdr == probe.EXPECTED_HEADER_8 else 'DIFF'} ({hdr.hex(' ')})")
            print(f"macconfig 0x4D1D..0x4D37    : {'OK' if mac == expected_mac else 'DIFF'}")
            return 0 if state in ("STOCK", "PATCHED") else 2
        finally:
            if not args.no_reset:
                probe.exit_bootloader_and_wait(client)


def run_write(args: argparse.Namespace, mode: str) -> int:
    probe.ensure_gg_closed(args.allow_gg)
    stock_blk, patched_blk, expected_mac = load_verified_blocks(
        Path(args.dump), Path(args.stock), Path(args.patched)
    )
    target_blk = patched_blk if mode == "flash" else stock_blk
    target_sha = sha256_bytes(target_blk)

    require_confirmation(mode.upper(), args.confirm)

    print(f"Action : {mode.upper()} 0x2000..0x2FFF (SHA-256 cible = {target_sha})")
    bl = probe.enter_bootloader(settle=args.settle, trace=args.trace)
    with probe.HidFeatureHandle(bl, trace=args.trace) as handle:
        client = probe.AvneraRxClient(handle, slow=args.slow)
        write_started = False
        write_verified = False
        try:
            setup_i2c_engine(client)

            # Contrôles pré-écriture obligatoires
            hdr_before = client.eeprom_read_block(EXPECTED_REG_BASE, EXPECTED_BUF_ADDR, 0x0000, 8)
            if hdr_before != probe.EXPECTED_HEADER_8:
                raise RuntimeError(f"En-tête 0x0000 inattendu avant écriture : {hdr_before.hex(' ')}")
            live_before = read_full_block_2000(client)
            outside_matches_stock = (
                live_before[:PATCH_REL_START] == stock_blk[:PATCH_REL_START]
                and live_before[PATCH_REL_END:] == stock_blk[PATCH_REL_END:]
            )
            if not outside_matches_stock:
                raise RuntimeError(
                    f"Contenu actuel de 0x2000..0x2FFF modifié hors de 0x24EC..0x2558 "
                    f"(SHA-256={sha256_bytes(live_before)}). Abandon."
                )
            if live_before == target_blk:
                print(f"Le bloc 0x2000..0x2FFF contient déjà la version {mode.upper()} — aucune écriture nécessaire.")
                return 0

            # Écriture unique du bloc 0x2000..0x2FFF
            print("Écriture du bloc 0x2000..0x2FFF (4096 octets)...")
            write_started = True
            write_block_2000(handle, client, target_blk)

            # Relecture intégrale obligatoire AVANT soft-reset
            print("Relecture de vérification intégrale (4096 octets)...")
            live_after = read_full_block_2000(client)
            if live_after != target_blk:
                diffs = [i for i in range(TARGET_LEN) if live_after[i] != target_blk[i]]
                raise RuntimeError(
                    f"ÉCHEC vérification post-écriture ! {len(diffs)} octet(s) différent(s), "
                    f"premier écart à 0x{TARGET_ADDR + diffs[0]:04X}. "
                    "Casque laissé en 170D:0101 pour sécurité."
                )
            hdr_after = client.eeprom_read_block(EXPECTED_REG_BASE, EXPECTED_BUF_ADDR, 0x0000, 8)
            mac_after = client.eeprom_read_block(
                EXPECTED_REG_BASE,
                EXPECTED_BUF_ADDR,
                probe.MACCONFIG_START,
                probe.MACCONFIG_END - probe.MACCONFIG_START,
            )
            assert hdr_after == probe.EXPECTED_HEADER_8, "En-tête 0x0000 modifié !"
            assert mac_after == expected_mac, "macconfig 0x4D1D modifié !"
            write_verified = True

            print(f"VÉRIFICATION OK : 4096/4096 octets conformes ({mode.upper()}).")
            print("En-tête 0x0000..0x0007 et macconfig 0x4D1D..0x4D37 intacts.")
            return 0
        finally:
            if args.no_reset:
                print("(--no-reset actif : le casque reste en 170D:0101)")
            elif write_started and not write_verified:
                print(
                    "SÉCURITÉ : écriture démarrée mais non vérifiée — pas de soft-reset, "
                    "le casque reste en 170D:0101 pour diagnostic/restauration."
                )
            else:
                probe.exit_bootloader_and_wait(client)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Flash/restauration/vérification ciblée du bloc 0x2000..0x2FFF (Arctis 7 2019 RX)."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dump", default="arctis7_rx_eeprom_64k.bin")
        p.add_argument("--stock", default="stock_block_2000.bin")
        p.add_argument("--patched", default="patched_block_2000.bin")
        p.add_argument("--allow-gg", action="store_true")
        p.add_argument("--trace", action="store_true")
        p.add_argument("--slow", type=float, default=1.0)
        p.add_argument("--settle", type=float, default=2.0)
        p.add_argument("--no-reset", action="store_true")

    p_ver = sub.add_parser("verify", help="Lecture seule : vérifie si le bloc 0x2000 est STOCK ou PATCHED.")
    add_common(p_ver)
    p_ver.set_defaults(func=run_verify)

    p_fl = sub.add_parser("flash", help="Écrit uniquement patched_block_2000.bin puis relit et vérifie.")
    add_common(p_fl)
    p_fl.add_argument("--confirm", default=None, help="Passer FLASHER pour confirmer sans invite.")
    p_fl.set_defaults(func=lambda a: run_write(a, "flash"))

    p_rs = sub.add_parser("restore", help="Restaure uniquement stock_block_2000.bin puis relit et vérifie.")
    add_common(p_rs)
    p_rs.add_argument("--confirm", default=None, help="Passer FLASHER pour confirmer sans invite.")
    p_rs.set_defaults(func=lambda a: run_write(a, "restore"))

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrompu.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"ERREUR : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
