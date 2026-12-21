#!/usr/bin/env python3
"""Audit et assemblage hors ligne du patch batterie minimal v2 — Arctis 7 2019 (RX).

Aucune communication USB. Travaille exclusivement sur une sauvegarde EEPROM
locale de 65 536 octets (non distribuée) et exporte les deux blocs 4 Ko :
  - stock_block_2000.bin   (0x2000..0x2FFF d'origine)
  - patched_block_2000.bin (0x2000..0x2FFF avec patch v2 0x24EC..0x2558 uniquement)
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

EXPECTED_DUMP_SIZE = 65536
EXPECTED_HEADER_8 = bytes.fromhex("6a 00 95 5a 0d bc 60 bb")
EXPECTED_CLIENTRUN_CHECKSUM = 0x8D
EXPECTED_STOCK_ROUTINE_SHA256 = (
    "7aaada3e011afe3eac4173ba2c554d144859a367d594880f5087b515ed878f3d"
)
OFFICIAL_EF_PATH = Path(
    r"C:\Program Files\SteelSeries\GG\apps\engine\firmware\272110254"
    r"\firmware-arctis-7-2018-rx-v1.19.0.ef"
)
OFFICIAL_EF_SHA256 = (
    "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e"
)
MACCONFIG_START = 0x4D1D

PATCH_START = 0x24EC
PATCH_END = 0x2559  # exclusif -> 109 octets (0x24EC..0x2558 inclus)
BLOCK_START = 0x2000
BLOCK_END = 0x3000  # exclusif -> 4096 octets
JUMP_THRESHOLD = 15  # 0x0F : autorise une hausse >= +15 pts hors charge

ALLOWED_OPCODES = frozenset({
    0x10,  # NOP / TST R0
    0x15,  # MOV R0, R5
    0x28,  # CLR R0
    0x51,  # ADD R0, R1
    0x71,  # MOV R1, R0
    0x75,  # MOV R5, R0
    0x79,  # CMP R0, R1
    0x90,  # JNZ rel8
    0x91,  # JNC rel8
    0x98,  # JZ rel8
    0x99,  # JC rel8
    0xC8,  # MOV [imm16], R0
    0xE0,  # MOV R0, imm8
    0xE1,  # MOV R1, imm8
    0xE8,  # MOV R0, [imm16]
    0xE9,  # MOV R1, [imm16]
})


def assemble_patch(target_sum8: int) -> tuple[bytes, dict[str, int]]:
    """Assemble le patch chirurgical v2 de 109 octets à 0x24EC..0x2559."""
    code = bytearray()
    labels: dict[str, int] = {}
    fixups: list[tuple[int, str]] = []

    def mark(name: str) -> None:
        assert name not in labels, f"Label dupliqué : {name}"
        labels[name] = PATCH_START + len(code)

    def emit(hex_bytes: str) -> None:
        code.extend(bytes.fromhex(hex_bytes))

    def branch(op: int, target: str) -> None:
        assert op in (0x90, 0x91, 0x98, 0x99)
        code.append(op)
        fixups.append((len(code), target))
        code.append(0)

    # 1. R5 <= 100 : inchangé ; R5 == 255 : ignoré ; R5 in 101..254 : borné à 100
    emit("e1 65 15 79")               # MOV R1, #101; MOV R0, R5; CMP R0, R1
    branch(0x91, "valid_r5")          # JNC valid_r5 (R5 < 101)
    emit("e1 ff 79")                  # MOV R1, #255; CMP R0, R1
    branch(0x98, "ret_zero")          # JZ ret_zero (sentinelle 255 uniquement)
    emit("e0 64 75")                  # MOV R0, #100; MOV R5, R0
    mark("valid_r5")

    # 2. Premier calcul après cold boot (ED6F != 0) : accepter immédiatement
    emit("e8 6f ed")                  # MOV R0, [0xED6F]
    branch(0x90, "accept")            # JNZ accept

    # 3. Ancienne jauge invalide / inconnue (EDED != 0 ou EDEC >= 101) : accepter
    emit("e8 ed ed")                  # MOV R0, [0xEDED]
    branch(0x90, "accept")            # JNZ accept
    emit("e9 ec ed e0 65 79")         # MOV R1, [0xEDEC]; MOV R0, #101; CMP R0, R1
    branch(0x91, "accept")            # JNC accept (101 <= old <=> old >= 101)

    # 4. Comparaison R5 (nouvelle) vs R1 (ancienne jauge valide 0..100)
    emit("15 79")                     # MOV R0, R5; CMP R0, R1
    branch(0x99, "rise")              # JC rise (R5 >= old)

    # Baisse (R5 < old) : accepter seulement hors charge (EED7 == 0)
    emit("e8 d7 ee")                  # MOV R0, [0xEED7]
    branch(0x98, "accept")            # JZ accept
    branch(0x90, "led")               # JNZ led (en charge : refuser baisse)

    # 5. Hausse ou égalité (R5 >= old)
    mark("rise")
    emit("e8 d7 ee")                  # MOV R0, [0xEED7]
    branch(0x90, "accept")            # JNZ accept (en charge : autoriser hausse)
    # Hors charge (EED7 == 0) : autoriser si R5 >= old + JUMP_THRESHOLD
    emit(f"e0 {JUMP_THRESHOLD:02x}")  # MOV R0, #15
    emit("51 71 15 79")               # ADD R0, R1; MOV R1, R0; MOV R0, R5; CMP R0, R1
    branch(0x91, "led")               # JNC led (petit rebond < +15 : filtrer)

    # 6. Accepter la nouvelle mesure valide
    mark("accept")
    emit("28 c8 ed ed 15 c8 ec ed")   # CLR R0; MOV [0xEDED], R0; MOV R0, R5; MOV [0xEDEC], R0

    # 7. Mettre à jour le code LED (1=vert >=50, 3=jaune >=20, 2=rouge <20) et effacer ED6F
    mark("led")
    emit("e8 ec ed e1 32 79")         # MOV R0, [0xEDEC]; MOV R1, #50; CMP R0, R1
    branch(0x91, "check20")           # JNC check20
    emit("e0 01")                     # MOV R0, #1 (vert)
    branch(0x90, "store_led")         # JNZ store_led

    mark("check20")
    emit("e1 14 79")                  # MOV R1, #20; CMP R0, R1
    branch(0x91, "red")               # JNC red
    emit("e0 03")                     # MOV R0, #3 (jaune)
    branch(0x90, "store_led")         # JNZ store_led

    mark("red")
    emit("e0 02")                     # MOV R0, #2 (rouge)

    mark("store_led")
    emit("c8 49 ee 28 c8 6f ed")      # MOV [0xEE49], R0; CLR R0; MOV [0xED6F], R0

    # Octet de compensation de la somme modulo 256 de clientRun (0x0D66 = 0x8D)
    emit("e1")                        # MOV R1, #pad_byte (R1 déjà modifié par les CMP)
    checksum_pad_pos = len(code)
    emit("00")

    # Remplir avec NOP (0x10) jusqu'à 0x2558 (ret_zero = CLR R0)
    used_before_pad = len(code)
    max_body = (PATCH_END - PATCH_START) - 1
    assert used_before_pad <= max_body, (
        f"Patch trop long : {used_before_pad} > {max_body} octets"
    )
    while len(code) < max_body:
        emit("10")

    mark("ret_zero")
    emit("28")                        # CLR R0 -> tombe dans 0x2559: POP R6; POP R7; RET

    assert len(code) == PATCH_END - PATCH_START == 109
    assert labels["ret_zero"] == PATCH_END - 1 == 0x2558

    for pos, target in fixups:
        next_pc = PATCH_START + pos + 1
        delta = labels[target] - next_pc
        assert 0 <= delta <= 127, (
            f"Décalage de saut invalide vers {target} : {delta}"
        )
        code[pos] = delta

    # Compenser exactement la somme modulo 256 de 0x24EC..0x2558
    code[checksum_pad_pos] = (target_sum8 - sum(code)) & 0xFF
    assert (sum(code) & 0xFF) == (target_sum8 & 0xFF)

    return bytes(code), labels


def verify_dump(stock: bytes) -> None:
    """Vérifie que le dump correspond bien au firmware Arctis 7 2019 RX 1.19."""
    assert len(stock) == EXPECTED_DUMP_SIZE, f"Taille invalide : {len(stock)}"
    assert stock[:8] == EXPECTED_HEADER_8, "En-tête de boot différent de 6a 00 95 5a 0d bc 60 bb"
    assert stock[0x0D66] == EXPECTED_CLIENTRUN_CHECKSUM, (
        f"Checksum clientRun 0x0D66 inattendu : 0x{stock[0x0D66]:02X}"
    )
    assert ((sum(stock[0x0D67:0x3FDF]) + 1) & 0xFF) == EXPECTED_CLIENTRUN_CHECKSUM, (
        "Somme clientRun du dump incohérente avec 0x0D66 !"
    )
    routine_sha = hashlib.sha256(stock[PATCH_START : PATCH_END + 3]).hexdigest()
    assert routine_sha == EXPECTED_STOCK_ROUTINE_SHA256, (
        f"Routine batterie stock inattendue ({routine_sha})."
    )
    if OFFICIAL_EF_PATH.is_file():
        raw_ef = OFFICIAL_EF_PATH.read_bytes()
        if hashlib.sha256(raw_ef).hexdigest() == OFFICIAL_EF_SHA256:
            ef = bytes(int(line[:2], 16) for line in raw_ef.splitlines())
            diffs = [i for i in range(MACCONFIG_START) if stock[i] != ef[i]]
            assert not diffs, (
                f"{len(diffs)} différence(s) dans 0x0000..0x{MACCONFIG_START:04X} "
                f"vs .ef officiel (premier écart : 0x{diffs[0]:04X})."
            )
            print("  Référence GG .ef  : 0 octet différent sur 0x0000..0x4D1C")


def verify_static(stock: bytes, patched: bytes, patch_bytes: bytes) -> None:
    """Vérifie tous les invariants statiques du patch."""
    assert len(stock) == EXPECTED_DUMP_SIZE
    assert len(patched) == EXPECTED_DUMP_SIZE
    assert patched[PATCH_END : PATCH_END + 3] == bytes.fromhex("8e 8f b9")
    assert (sum(patch_bytes) & 0xFF) == (sum(stock[PATCH_START:PATCH_END]) & 0xFF), (
        "Somme 8 bits de la zone patchée différente du stock !"
    )
    assert ((sum(patched[0x0D67:0x3FDF]) + 1) & 0xFF) == patched[0x0D66] == EXPECTED_CLIENTRUN_CHECKSUM, (
        "Checksum clientRun (0x0D66) invalide !"
    )

    diffs = [i for i in range(len(stock)) if stock[i] != patched[i]]
    assert diffs, "Aucune différence trouvée"
    assert all(PATCH_START <= i < PATCH_END for i in diffs), (
        "Modification détectée hors de 0x24EC..0x2558 !"
    )

    pc = 0
    prev_op = None
    while pc < len(patch_bytes):
        op = patch_bytes[pc]
        assert op in ALLOWED_OPCODES, f"Opcode interdit 0x{op:02X} à 0x{PATCH_START + pc:04X}"
        if op in (0x91, 0x99):
            assert prev_op == 0x79, (
                f"JC/JNC sans CMP R0,R1 immédiat à 0x{PATCH_START + pc:04X} (prev=0x{prev_op:02X})"
            )
        if op in (0x90, 0x91, 0x98, 0x99):
            rel = patch_bytes[pc + 1]
            assert 0 <= rel <= 127, f"Saut arrière ou hors borne : {rel}"
            sz = 2
        elif op in (0xE0, 0xE1):
            sz = 2
        elif op in (0xC8, 0xE8, 0xE9):
            sz = 3
        else:
            sz = 1
        prev_op = op
        pc += sz
    assert pc == len(patch_bytes)


def disassemble(patch_bytes: bytes, labels: dict[str, int]) -> list[str]:
    inv = {addr: name for name, addr in labels.items()}
    lines: list[str] = []
    pc = 0
    while pc < len(patch_bytes):
        abs_pc = PATCH_START + pc
        if abs_pc in inv:
            lines.append(f"{inv[abs_pc]}:")
        op = patch_bytes[pc]
        if op == 0x10:
            sz, text = 1, "NOP"
        elif op == 0x15:
            sz, text = 1, "MOV R0, R5"
        elif op == 0x28:
            sz, text = 1, "CLR R0"
        elif op == 0x51:
            sz, text = 1, "ADD R0, R1"
        elif op == 0x71:
            sz, text = 1, "MOV R1, R0"
        elif op == 0x75:
            sz, text = 1, "MOV R5, R0"
        elif op == 0x79:
            sz, text = 1, "CMP R0, R1"
        elif op in (0x90, 0x91, 0x98, 0x99):
            mn = {0x90: "JNZ", 0x91: "JNC", 0x98: "JZ", 0x99: "JC"}[op]
            rel = patch_bytes[pc + 1]
            tgt = abs_pc + 2 + rel
            tag = inv.get(tgt, f"0x{tgt:04X}")
            sz, text = 2, f"{mn} {tag} (+{rel})"
        elif op in (0xE0, 0xE1):
            reg = "R0" if op == 0xE0 else "R1"
            val = patch_bytes[pc + 1]
            sz, text = 2, f"MOV {reg}, #0x{val:02X} ({val})"
        elif op == 0xC8:
            addr = int.from_bytes(patch_bytes[pc + 1 : pc + 3], "little")
            sz, text = 3, f"MOV [0x{addr:04X}], R0"
        elif op in (0xE8, 0xE9):
            reg = "R0" if op == 0xE8 else "R1"
            addr = int.from_bytes(patch_bytes[pc + 1 : pc + 3], "little")
            sz, text = 3, f"MOV {reg}, [0x{addr:04X}]"
        else:
            raise AssertionError(f"Opcode inattendu 0x{op:02X}")
        hx = patch_bytes[pc : pc + sz].hex(" ")
        lines.append(f"  0x{abs_pc:04X}: {hx:10s}  {text}")
        pc += sz
    return lines


def emulate_patch(fw: bytes, mem: dict[int, int], r5_val: int) -> None:
    """Émulateur strict avec effacement de C sur toute instruction non-CMP."""
    r = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, r5_val & 0xFF, 0x66, 0x77]
    z: bool | None = None
    c: bool | None = None
    pc = PATCH_START
    for _ in range(100):
        if pc == PATCH_END:
            assert r[6] == 0x66 and r[7] == 0x77, "R6/R7 altérés !"
            assert r[0] == 0, f"R0 != 0 à la sortie ({r[0]})"
            return
        op = fw[pc]
        pc += 1
        if op == 0x10:
            z = r[0] == 0
            c = None
        elif op == 0x15:
            r[0] = r[5]
            z = r[0] == 0
            c = None
        elif op == 0x28:
            r[0] = 0
            z = True
            c = None
        elif op == 0x51:
            r[0] = (r[0] + r[1]) & 0xFF
            z = r[0] == 0
            c = None
        elif op == 0x71:
            r[1] = r[0]
            z = r[1] == 0
            c = None
        elif op == 0x75:
            r[5] = r[0]
            z = r[5] == 0
            c = None
        elif op == 0x79:
            c = r[0] >= r[1]
            z = r[0] == r[1]
        elif op in (0x90, 0x98):
            assert z is not None
            rel = fw[pc]
            pc += 1
            if (op == 0x98 and z) or (op == 0x90 and not z):
                pc += rel
        elif op in (0x91, 0x99):
            assert c is not None
            rel = fw[pc]
            pc += 1
            if (op == 0x99 and c) or (op == 0x91 and not c):
                pc += rel
        elif op == 0xC8:
            addr = int.from_bytes(fw[pc : pc + 2], "little")
            pc += 2
            mem[addr] = r[0]
            c = None
        elif op in (0xE0, 0xE1):
            reg = op & 7
            r[reg] = fw[pc]
            pc += 1
            z = r[reg] == 0
            c = None
        elif op in (0xE8, 0xE9):
            reg = op & 7
            addr = int.from_bytes(fw[pc : pc + 2], "little")
            pc += 2
            r[reg] = mem[addr]
            z = r[reg] == 0
            c = None
        else:
            raise AssertionError(f"Opcode non simulé 0x{op:02X}")
    raise RuntimeError("Dépassement du nombre max de pas")


def reference_spec(mem: dict[int, int], val: int, mode: int) -> None:
    """Spécification Python indépendante du patch v2 (clamp 101..254 -> 100)."""
    mem[0xEED7] = mode
    if val == 255:
        return
    if val > 100:
        val = 100
    old_lo = mem[0xEDEC]
    old_hi = mem[0xEDED]
    first = mem[0xED6F]
    invalid_old = (old_hi != 0) or (old_lo >= 101)
    accept = False
    if first != 0 or invalid_old:
        accept = True
    elif val >= old_lo:
        accept = (mode != 0) or (val >= old_lo + JUMP_THRESHOLD)
    else:
        accept = mode == 0
    if accept:
        mem[0xEDEC] = val
        mem[0xEDED] = 0
    cur = mem[0xEDEC]
    mem[0xEE49] = 1 if cur >= 50 else (3 if cur >= 20 else 2)
    mem[0xED6F] = 0


def run_exhaustive_tests(patched: bytes) -> int:
    count = 0
    old_los = [*range(101), 255]
    for old_lo in old_los:
        for old_hi in (0, 255):
            for mode in (0, 1):
                for flag in (0, 1):
                    for val in range(256):
                        m1 = {
                            0xEDEC: old_lo,
                            0xEDED: old_hi,
                            0xEED7: mode,
                            0xED6F: flag,
                            0xEE49: 7,
                        }
                        m2 = m1.copy()
                        emulate_patch(patched, m1, val)
                        reference_spec(m2, val, mode)
                        assert m1 == m2, (
                            f"Écart old=({old_lo},{old_hi}) mode={mode} "
                            f"flag={flag} val={val}: got={m1} exp={m2}"
                        )
                        count += 1
    return count


def run_scenarios(patched: bytes) -> None:
    scenarios = [
        ("Charge éteinte + 3 répétitions + 17 + 79 (cold boot)", 18, 1, 0, [18, 18, 18, 17, 79], 79, 1),
        ("Charge éteinte + répétitions + 17 + 79 (veille ED6F=0)", 18, 0, 0, [18, 18, 17, 79], 79, 1),
        ("Anti-rebond après saut (18->79->82->85->92)", 18, 0, 0, [79, 82, 85, 92], 79, 1),
        ("Seuil exact +15 hors charge (85->100)", 85, 0, 0, [100], 100, 1),
        ("Fluctuations normales décharge (50->54->49->53->45)", 50, 0, 0, [54, 49, 53, 45], 45, 3),
        ("Batterie pleine 4.21V débranchée (old=116, R5=116 -> 100)", 116, 0, 0, [116], 100, 1),
        ("Charge murale -> pleine 4.21V (old=18, R5=116 -> 100)", 18, 0, 0, [116], 100, 1),
        ("En charge 4.22V (old=95, R5=150 -> 100)", 95, 0, 1, [150], 100, 1),
        ("Sentinelle 255 ignorée puis 116 borné à 100 (boot)", 18, 1, 0, [255, 116], 100, 1),
    ]
    print("\n=== Scénarios vérifiés ===")
    for name, init_old, init_flag, mode, seq, exp_val, exp_led in scenarios:
        m = {0xEDEC: init_old, 0xEDED: 0, 0xEED7: mode, 0xED6F: init_flag, 0xEE49: 2}
        trace = []
        for v in seq:
            emulate_patch(patched, m, v)
            trace.append(m[0xEDEC])
        assert m[0xEDEC] == exp_val and m[0xEE49] == exp_led, (name, trace, m)
        print(f"  OK  {name}: {seq} -> {trace} (LED={m[0xEE49]}, ED6F={m[0xED6F]})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dump",
        default="arctis7_rx_eeprom_64k.bin",
        help="Chemin du dump EEPROM 64 Ko local (défaut: arctis7_rx_eeprom_64k.bin).",
    )
    parser.add_argument(
        "--out-dir",
        default=".",
        help="Dossier de sortie pour stock_block_2000.bin et patched_block_2000.bin.",
    )
    args = parser.parse_args()

    dump_path = Path(args.dump)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== Audit statique ===")
    stock = dump_path.read_bytes()
    verify_dump(stock)

    stock_patch_sum = sum(stock[PATCH_START:PATCH_END]) & 0xFF
    patch_bytes, labels = assemble_patch(stock_patch_sum)
    patched = bytearray(stock)
    patched[PATCH_START:PATCH_END] = patch_bytes
    patched_bytes = bytes(patched)

    verify_static(stock, patched_bytes, patch_bytes)
    n_tests = run_exhaustive_tests(patched_bytes)

    diff_count = sum(a != b for a, b in zip(stock, patched_bytes))
    print(f"  Zone modifiée     : 0x{PATCH_START:04X}..0x{PATCH_END - 1:04X} ({len(patch_bytes)} o)")
    print(f"  Octets différents : {diff_count}")
    print(f"  Seuil anti-rebond : +{JUMP_THRESHOLD} points hors charge (EED7=0)")
    print(f"  Somme 8 bits zone : 0x{sum(patch_bytes) & 0xFF:02X} (stock=0x{stock_patch_sum:02X})")
    print(f"  Checksum clientRun: 0x{(sum(patched_bytes[0x0D67:0x3FDF]) + 1) & 0xFF:02X} (0x0D66=0x{patched_bytes[0x0D66]:02X})")
    print(f"  Transitions OK    : {n_tests:,} / {n_tests:,} (drapeau C strictement invalidé)")

    print("\n=== Désassemblage complet (0x24EC..0x2558) ===")
    for line in disassemble(patch_bytes, labels):
        print(line)

    run_scenarios(patched_bytes)

    stock_block = stock[BLOCK_START:BLOCK_END]
    patched_block = patched_bytes[BLOCK_START:BLOCK_END]
    stock_out = out_dir / "stock_block_2000.bin"
    patched_out = out_dir / "patched_block_2000.bin"
    stock_out.write_bytes(stock_block)
    patched_out.write_bytes(patched_block)

    print("\n=== Blocs 4 Ko exportés (0x2000..0x2FFF) ===")
    print(f"  {stock_out.name:24s} SHA-256 = {hashlib.sha256(stock_block).hexdigest()}")
    print(f"  {patched_out.name:24s} SHA-256 = {hashlib.sha256(patched_block).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
