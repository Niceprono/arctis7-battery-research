"""Audit V15 hors ligne, Python 3.10+. Exécuter avec python Audit-V15.py
Lecture du fichier officiel de GG. Aucun accès USB ni enregistrement de firmware.
Interprétation expérimentale de fragments de code. Les mesures sont injectées.
"""

from pathlib import Path
import hashlib

if not __debug__:
    raise SystemExit("Exécuter sans l'option -O pour activer les contrôles.")
source = Path(
    r"C:\Program Files\SteelSeries\GG\apps\engine\firmware\272110254\firmware-arctis-7-2018-rx-v1.19.0.ef"
)
raw = source.read_bytes()
if (
    hashlib.sha256(raw).hexdigest()
    != "9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e"
):
    raise SystemExit("Version du fichier différente de la version étudiée.")
stock = bytes(int(line[:2], 16) for line in raw.splitlines())


policy = None
invert_at = None


def run(
    fw, start, end, m, val, status=1, saved=0x73, live=0x39, initial1=0xA5, hook=None
):
    r = [0] * 8
    r[5] = val
    stack = []
    r[6] = saved
    if start in (0x2957, 0x2958):
        # Résultat injecté à la sortie du premier appel externe. R6 empilé à 2931.
        stack.append(saved)
        r[6] = live
        r[1] = initial1
        r[0] = status
        z = status == 0
    z = c = None
    pc = start
    for _ in range(100):
        if pc == end:
            if start in (0x1360, 0x12F7, 0x13A8, 0x2957, 0x2958, 0x2931):
                return (pc, r, stack)
            return
        if hook:
            hook(pc, r, stack, m)
        x = fw[pc]
        k = x & 7
        pc += 1
        n = fw[pc]
        addr = n + fw[pc + 1] * 256
        if x == 0x80:
            stack.append(r[0])
            continue
        if x == 0x88:
            r[0] = stack.pop()
            continue
        if x == 0x86:
            stack.append(r[6])
            continue
        if x == 0x8E:
            r[6] = stack.pop()
            continue
        if x == 0xB9:
            assert stack == [] and r[6] == saved
            return (None, r, stack)
        if x == 0xBC:
            pc = addr - 0xADF9
            continue
        if x in (0x90, 0x91, 0x98, 0x99):
            cond = c if x in (0x99, 0x91) else z
            if pc - 1 == invert_at:
                cond = not cond
            assert cond is not None
            pc += 1 + ((n if n < 128 else n - 256) if cond == (x >= 0x98) else 0)
            continue
        if x in range(0xC8, 0xD0):
            m[addr] = r[k]
            pc += 2
            continue
        if x in range(0xE0, 0xE8):
            r[k] = n
            pc += 1
        elif x in range(0xE8, 0xF0):
            r[k] = m[addr]
            # Hypothèses de test, sans attribution au matériel.
            if x == 0xE8 and c is not None and policy is not None:
                c = policy
            pc += 2
        elif x <= 7:
            r[k] = (r[k] + 1) & 255
        else:
            if x == 0x40:
                r[0] = (r[0] - 1) & 255
            elif x == 0x67:
                z = (r[0] & 128) == 0
                continue
            elif x == 0x60:
                z = (r[0] & 1) == 0
                continue
            elif x == 0x30:
                # Hypothèse RLC R0. Seul le bit 0 du résultat sera testé.
                assert c is not None
                r[0], c = ((r[0] << 1) | int(c)) & 255, r[0] >= 128
            elif x in (0x62, 0x63):
                z = (r[0] & (1 << (x & 7))) == 0
                continue
            elif x in (0x22, 0x23, 0x24, 0x25):
                r[0] &= r[k]
            elif x in (0x72, 0x73, 0x75):
                r[k] = r[0]
            elif x in (0x12, 0x13, 0x14):
                r[0] = r[k]
            elif x == 0x61:
                z = (r[0] & 2) == 0
                continue
            elif x == 0x51:
                r[0] = (r[0] + r[1]) & 255
            elif x == 0x10:
                pass
            elif x == 0x19:
                r[0] |= r[1]
            elif x in (0x29, 0x2B):
                r[0] ^= r[k]
            elif x == 0x28:
                r[0] = 0
            elif x in (0x79, 0x7A, 0x7D):
                c = r[0] >= r[k]
                z = r[0] == r[k]
                continue
            elif x == 0x4C:
                v = r[0] - r[4] - (not c)
                r[0] = v & 255
            elif x in (0x15, 0x16):
                r[0] = r[k]
            elif x == 0x71:
                r[1] = r[0]
            elif x == 0x76:
                r[6] = r[0]
            elif x == 0x74:
                r[4] = r[0]
            else:
                raise NotImplementedError(hex(pc - 1), hex(x))
            k = 0
        z = r[k] == 0
    raise TimeoutError


def measure(fw, m, guess, plugged):
    m[0xEED7] = plugged
    run(fw, 0x24EC, 0x2559, m, guess)
    return m[0xEDEC]


fw = bytearray(stock)
assert stock[
    0x2960:0x297A
].hex() == "e9ecede0ff29e9eded79980ae0ff c8ededc8eced900428c8eded".replace(" ", "")
fw[0x2960:0x2977] = bytes.fromhex(
    "e1 65 e8 ec ed 79 99 07 e9 ed ed 51 00 98 05 e0 ff c8 ec ed c8 ed ed"
)
# Rassembler les quatre mises à zéro, réarmer la première lecture une fois,
# puis rétablir la valeur FC avant l'appel suivant. Ordre des écritures modifié.
fw[0x2977:0x298D] = bytes.fromhex(
    "28 c8 3b b5 c8 3d b5 c8 3e b5 c8 42 b5 00 c8 6f ed e0 fc c8 3c b5"
)
fw[0x24EC:0x24FD] = bytes.fromhex("e1 65 15 79 99 67 e8 6f ed 90 24 e8 ed ed 90 1f 10")
assert len(stock) == len(fw) and fw[0x2559:0x255C].hex() == "8e8fb9"


def init(a, b, first):
    m = {0xEDEC: a, 0xEDED: b, 0xED6F: first, 0xEE49: 7}
    result = run(v10, 0x2958, 0x299C, m, 0)
    assert result[0] == 0x299C
    run(v10, 0x3390, 0x33BC, m, 0)
    assert m[0xEE49] == 0
    assert m[0xED6F] == 1
    assert all(m[k] == v for k, v in reference.items())
    return m


# Les deux fonctions suivantes modélisent les sorties souhaitées en Python.
# Le protocole HID et la mémoire persistante ne sont pas émulés.
def display(m):
    return m[0xEDEC] if m[0xEDED] == 0 and m[0xEDEC] <= 100 else None


def save(m):
    v = display(m)
    return None if v is None else (v, 255 - v)


reference = {}
run(stock, 0x297A, 0x299C, reference, 0)
assert stock[0x299C:0x299F].hex() == "bf114d"
assert stock[0x1070:0x1073].hex() == "bf2ad7"
assert stock[0x121C:0x121F].hex() == "bff3d1"
assert (
    stock[:0x24EC] == fw[:0x24EC]
    and stock[0x24FD:0x2960] == fw[0x24FD:0x2960]
    and stock[0x298D:] == fw[0x298D:]
)
# V6. Le nom 'réveil' ci-dessous désigne une hypothèse sur EDE3.
assert stock[0x12F7:0x130D].hex() == "86e601e8e3ed9803bc9fc116cee3edc8dded28c8e2ed"
assert stock[0x13A6:0x13A8].hex() == "8eb9"
assert stock[0x17E7:0x17EA].hex() == "bcf0c0"
assert stock[0x1AF6:0x1AF9].hex() == "bff0c0"
v5 = bytes(fw)
fw[0x12F7:0x130D] = bytes.fromhex(
    "e8 e3 ed 98 01 b9 86 00 76 ce e3 ed c8 dd ed ce 6f ed 28 c8 e2 ed"
)
assert (
    len(fw) == len(stock) and fw[:0x12F7] == v5[:0x12F7] and fw[0x130D:] == v5[0x130D:]
)


def wake(image, m):
    return run(image, 0x12F7, 0x130D, m, 0)


def standby(old, state=0):
    return {0xEDEC: old, 0xEDED: 0, 0xED6F: 0, 0xEDE3: state, 0xEE49: 2}


# V7 : les transitions sont simulées en Python. Le marqueur de cycle
# n'est pas une adresse RAM identifiée sur le casque.
v6 = bytes(fw)
assert stock[0x13A8:0x13B2].hex() == "e8e3ed9001b928c8e3ed"
assert stock[0x1435:0x1438].hex() == "bfa1c1"
assert stock[0x11BF:0x11C3].hex() == "28c8e3ed"


class Cycle:
    def __init__(self, old):
        self.m = init(old, 255 - old, 0)
        self.m[0xEDE3] = 0
        self.stopped = False
        self.accepted = 0

    def power_off(self):
        # Distinguer le retour anticipé de l'écriture réelle à 0x13AF.
        state = run(stock, 0x13A8, 0x13B2, self.m, 0)
        if state[0] == 0x13B2:
            self.stopped = True
            self.m[0xED6F] = 0

    def power_on(self):
        # Employer le prologue d'origine, sans le réarmement systématique V6.
        state = wake(stock, self.m)
        if state[0] == 0x130D and self.stopped:
            self.stopped = False
            self.m[0xED6F] = 1

    def sample(self, val, mode=0):
        pending = self.m[0xED6F]
        measure(v5, self.m, val, mode)
        if pending and not self.m[0xED6F]:
            self.accepted += 1
        return display(self.m)


# V9. Interprétation en mémoire uniquement. Aucun export de firmware.
v9 = bytearray(v5)
base = 0x24EC
code = bytearray()
labels = {}
links = []


def mark(name):
    assert name not in labels
    labels[name] = base + len(code)


def emit(hexbytes):
    code.extend(bytes.fromhex(hexbytes))


def branch(op, name):
    links.append((len(code) + 1, name))
    code.extend([op, 0])


def jump(offset):
    return bytes([0xBC]) + (offset + 0xADF9).to_bytes(2, "little")


# Première mesure : écarter les données hors plage sans consommer la demande.
emit("e1 65 15 79")
branch(0x99, "retour")
emit("e8 6f ed 40")
branch(0x90, "cache")
emit("c8 6f ed")
branch(0x98, "accepter")
# Ancienne valeur hors plage : accepter même pendant la veille, sans effacer l'état 2.
mark("cache")
emit("e8 ec ed e1 65 79")
branch(0x99, "accepter")
# Tester la retenue immédiatement après CMP, avant de lire le mode.
emit("e9 ec ed 15 79")
branch(0x99, "hausse")
emit("e8 d7 ee")
branch(0x90, "voyant")
branch(0x98, "accepter")
mark("hausse")
emit("e8 d7 ee")
branch(0x98, "voyant")
branch(0x90, "accepter")
# Les deux chemins suivants ne sont empruntés que par les appels d’arrêt et de reprise.
mark("arret")
emit("c8 e3 ed 00 00 c8 6f ed 28")
code.extend(jump(0x13B2))
mark("reprise")
emit("c8 dd ed e8 6f ed 61")
branch(0x98, "suite")
emit("ce 6f ed")
mark("suite")
code.extend(jump(0x1309))
mark("accepter")
emit("15 e1 00 c9 ed ed c8 ec ed")
mark("voyant")
emit("e8 ec ed e1 32 79 91 04 e0 01 90 0b e1 14 79 91 04 e0 03 90 02 e0 02 c8 49 ee 28")
mark("retour")
assert labels["retour"] == 0x2559, labels
for at, name in links:
    delta = labels[name] - (base + at + 1)
    assert 0 <= delta <= 127
    code[at] = delta
v9[base:0x2559] = code
v9[0x13AF:0x13B2] = jump(labels["arret"])
v9[0x1306:0x1309] = jump(labels["reprise"])
assert len(v9) == len(stock)
assert v9[0x2960:0x299C] == v5[0x2960:0x299C]
assert all(v9[i + 1] in (0x91, 0x99) for i in range(base, 0x2559) if v9[i] == 0x79)


# V10 : partager la validation et le traitement d’échec, sans modifier les appels externes.
assert stock[0x2931] == 0x86 and stock[0x2955:0x2960].hex() == "bf114d719005e003bcd7d7"
assert stock[0x29A2:0x29A6].hex() == "e0039038" and stock[0x29DE:0x29E0].hex() == "8eb9"
v10 = bytearray(v9)
v10[0x2958:0x298D] = (
    bytes.fromhex("76 e0 01 c8 6f ed 16 98 0f")
    + v9[0x2960:0x2977]
    + bytes.fromhex("16 98 27")
    + v9[0x2977:0x2984]
    + v9[0x2988:0x298D]
)
assert (
    len(v10) == len(v9) and v10[:0x2958] == v9[:0x2958] and v10[0x298D:] == v9[0x298D:]
)


# V11. Ne pas poser d’hypothèse sur le drapeau Z après POP.
v11 = bytearray(v10)
assert stock[0x2937:0x2939].hex() == "e0ff"
v11[0x2937:0x2957] = bytes([0]) + stock[0x2939:0x2958]
v11[0x2957:0x298D] = (
    bytes.fromhex(
        "80 71 98 0f e9 ed ed e0 9a 79 99 07 e8 ec ed 51 00 98 05 e0 ff c8 ec ed c8 ed ed e0 01 c8 6f ed 88 10 98 27"
    )
    + v10[0x297B:0x298D]
)
assert len(v11) == len(stock)
assert v11[0x2954:0x2957] == stock[0x2955:0x2958]
assert v11[:0x2937] == v10[:0x2937] and v11[0x298D:] == v10[0x298D:]
first, second = {}, {}
assert (
    run(stock, 0x2931, 0x2955, first, 0)[1:] == run(v11, 0x2931, 0x2954, second, 0)[1:]
)
assert first == second


# Prototype V12 : protection du chargement initial, seulement si clientRun
# réinitialise bien les données de l'image. Aucune modification de la ROM.
v12 = bytearray(v11)
assert v12[0x3F76] == 1 and 0xED6F - 0xADF9 == 0x3F76
v12[0x3F76] = 128
base = 0x24EC
code = bytearray()
labels = {}
links = []


def mark(name):
    assert name not in labels
    labels[name] = base + len(code)


def emit(hexbytes):
    code.extend(bytes.fromhex(hexbytes))


def branch(op, name):
    links.append((len(code) + 1, name))
    code.extend([op, 0])


def jump(offset):
    return bytes([0xBC]) + (offset + 0xADF9).to_bytes(2, "little")


# Première mesure : écarter les données hors plage sans consommer la demande.
emit("e1 65 15 79")
branch(0x99, "retour")
emit("e8 6f ed 67")
branch(0x90, "retour")
emit("40")
branch(0x90, "cache")
emit("c8 6f ed")
branch(0x98, "accepter")
# Ancienne valeur hors plage : accepter même pendant la veille, sans effacer l'état 2.
mark("cache")
emit("e8 ec ed e1 65 79")
branch(0x99, "accepter")
# Tester la retenue immédiatement après CMP, avant de lire le mode.
emit("10 7d")
branch(0x91, "hausse")
emit("e8 d7 ee")
branch(0x90, "voyant")
branch(0x98, "accepter")
mark("hausse")
emit("e8 d7 ee")
branch(0x98, "voyant")
branch(0x90, "accepter")
# Les deux chemins suivants ne sont empruntés que par les appels d’arrêt et de reprise.
mark("arret")
emit("c8 e3 ed 00 00 c8 6f ed 28")
code.extend(jump(0x13B2))
mark("reprise")
emit("c8 dd ed e8 6f ed 61")
branch(0x98, "suite")
emit("ce 6f ed")
mark("suite")
code.extend(jump(0x1309))
mark("accepter")
emit("15 e1 00 c9 ed ed c8 ec ed")
mark("voyant")
emit("e8 ec ed e1 32 79 91 04 e0 01 90 0b e1 14 79 91 04 e0 03 90 02 e0 02 c8 49 ee 28")
mark("retour")
assert labels["retour"] == 0x2559, labels
for at, name in links:
    delta = labels[name] - (base + at + 1)
    assert 0 <= delta <= 127
    code[at] = delta

v12[base:0x2559] = code
assert (
    len(v12) == len(stock)
    and v12[labels["arret"] : 0x2559] == v11[labels["arret"] : 0x2559]
)

# V13. Garder le verrou jusqu'à la fin de l'initialisation du voyant.
v13 = bytearray(v12)
assert v12[0x2972:0x2977].hex() == "e001c86fed"
assert stock[0x10BA:0x10BD].hex() == "bf89e1"
v13[0x2973] = 128
assert (
    stock[0x3390:0x33BD].hex()
    == "e003c853ee28c855eee0c8c854eee0eec84eeee0a3c84deee0eec852eee0a3c851ee28c849eec850eec84feeb9"
)
# Regrouper les écritures identiques libère cinq octets. Ordre modifié.
v13[0x3390:0x33BC] = bytes.fromhex(
    "e0 03 c8 53 ee e0 c8 c8 54 ee e0 ee c8 4e ee c8 52 ee e0 a3 c8 4d ee c8 51 ee 28 c8 55 ee c8 49 ee c8 50 ee c8 4f ee 00 c8 6f ed 28"
)
assert len(v13) == len(stock)
assert v13[base:0x2559] == v12[base:0x2559]

# V14, copie volatile. 101 (0x65) sert à la fois de borne et de marqueur
# de seconde chance. Son bit 1 est nul, comme pour 1 et 0.
v14 = bytearray(v13)
labels, links, code = {}, [], bytearray()
emit("e1 65 15 79")
branch(0x99, "retour")
emit("e8 6f ed 67")
branch(0x90, "retour")
emit("60")
branch(0x98, "cache")
emit("40")
branch(0x90, "consommer")
emit("e8 ec ed 7d")
branch(0x90, "consommer")
emit("c9 6f ed")
branch(0x98, "voyant")
mark("consommer")
emit("28 c8 6f ed")
branch(0x98, "accepter")
mark("arret")
emit("c8 e3 ed 00 00 c8 6f ed 28")
code.extend(jump(0x13B2))
mark("reprise")
emit("e8 6f ed 61")
branch(0x98, "suite")
emit("ce 6f ed")
mark("suite")
code.extend(jump(0x1309))
mark("cache")
emit("e8 ec ed 79")
branch(0x99, "accepter")
# Le bit 0 représente (ancienne >= nouvelle) XOR mode, mode 0 ou 1.
emit("7d 30 e9 d7 ee 29 60")
branch(0x98, "voyant")
mark("accepter")
emit("28 c8 ed ed 15 c8 ec ed")
mark("voyant")
emit("e8 ec ed e1 32 79 91 04 e0 01 90 0b e1 14 79 91 04 e0 03 90 02 e0 02 c8 49 ee 28")
while base + len(code) < 0x2559:
    emit("10")
mark("retour")
assert labels["retour"] == 0x2559, labels
for at, name in links:
    delta = labels[name] - (base + at + 1)
    assert 0 <= delta <= 127
    code[at] = delta
v14[base:0x2559] = code
v14[0x13AF:0x13B2] = jump(labels["arret"])
# Écriture EDDD replacée dans le prologue pour gagner trois octets.
v14[0x12F7:0x1309] = bytes.fromhex(
    "e8 e3 ed 98 01 b9 86 00 76 ce e3 ed c8 dd ed"
) + jump(labels["reprise"])
assert len(v14) == len(stock)
assert all(
    0x12F7 <= k < 0x1309 or 0x13AF <= k < 0x13B2 or base <= k < 0x2559
    for k, (x, y) in enumerate(zip(v13, v14))
    if x != y
)
print(len(code), "octets", {k: hex(v) for k, v in labels.items()})
# V15, deux répétitions, état 8 en veille et verrou 128 prioritaire.
v15 = bytearray(v13)
labels, links, code = {}, [], bytearray()
emit("e1 65 15 79")
branch(0x99, "retour")
emit("e8 6f ed 67")
branch(0x90, "retour")
emit("60")
branch(0x98, "cache")
emit("62")
branch(0x90, "consommer")
emit("00 00 71 e8 ec ed 7d")
branch(0x90, "consommer")
emit("c9 6f ed")
branch(0x98, "voyant")
mark("consommer")
emit("28 c8 6f ed")
branch(0x98, "accepter")
mark("arret")
emit("c8 e3 ed e8 6f ed 67")
branch(0x90, "fin_arret")
emit("e0 08 c8 6f ed")
mark("fin_arret")
emit("28")
code.extend(jump(0x13B2))
mark("cache")
emit("e8 ec ed 79")
branch(0x99, "accepter")
# Le bit 0 représente (ancienne >= nouvelle) XOR mode, mode 0 ou 1.
emit("7d 30 e9 d7 ee 29 60")
branch(0x98, "voyant")
mark("accepter")
emit("28 c8 ed ed 15 c8 ec ed")
mark("voyant")
emit("e8 ec ed e1 32 79 91 04 e0 01 90 0b e1 14 79 91 04 e0 03 90 02 e0 02 c8 49 ee 28")
while base + len(code) < 0x2559:
    emit("10")
mark("retour")
assert labels["retour"] == 0x2559, labels
for at, name in links:
    delta = labels[name] - (base + at + 1)
    assert 0 <= delta <= 127
    code[at] = delta
v15[base:0x2559] = code
# Réduire les masques nuls sans retirer les lectures de F150..F153.
# La branche non nulle rejoint 1389, la branche nulle reprend à 1387.
assert (
    stock[0x136C:0x1387].hex()
    == "80282280282373e002247428257588728812900913900614900315"
)
labels["reprise"] = 0x1379
v15[0x136C:0x1387] = (
    bytes.fromhex("28 72 73 75 e0 02 24 74 10 90 12 98 0e e8 6f ed 63 98 03 ce 6f ed")
    + jump(0x1309)
    + bytes.fromhex("10 10")
)
v15[0x13AF:0x13B2] = jump(labels["arret"])
# Écriture EDDD replacée dans le prologue pour gagner trois octets.
v15[0x12F7:0x1309] = bytes.fromhex(
    "e8 e3 ed 98 01 b9 86 00 76 ce e3 ed c8 dd ed"
) + jump(labels["reprise"])
assert len(v15) == len(stock)
assert all(
    0x136C <= k < 0x1387
    or 0x12F7 <= k < 0x1309
    or 0x13AF <= k < 0x13B2
    or base <= k < 0x2559
    for k, (x, y) in enumerate(zip(v13, v15))
    if x != y
)
print(len(code), "octets", {k: hex(v) for k, v in labels.items()})
# Interpréter séparément les instructions présumées de sauvegarde/restauration.
from random import Random

rng = Random(930)
area = range(0xB0E6, 0xB0F1)
assert stock[0x1FD1:0x2005] == stock[0x2013:0x2047]
assert v15[0x1FD1:0x207F] == stock[0x1FD1:0x207F]
assert stock[0x10CA:0x10D4].hex() == "e0cdc87db0e0cac87cb0"
assert stock[0x1138:0x1142].hex() == "e0cec86db0e00cc86cb0"
assert 0x1FD1 + 0xADF9 == 0xCDCA and 0x2013 + 0xADF9 == 0xCE0C


def frame(a, b, r, stack, m):
    while a < b:
        op = v15[a]
        a += 1
        if 0x80 <= op <= 0x87:
            stack.append(r[op & 7])
        elif 0x88 <= op <= 0x8F:
            r[op & 7] = stack.pop()
        elif op in (0xE8, 0xC8):
            addr = int.from_bytes(v15[a : a + 2], "little")
            a += 2
            assert addr in area
            if op == 0xE8:
                r[0] = m[addr]
            else:
                m[addr] = r[0]
        else:
            raise ValueError(hex(op))
    assert a == b


assert v15[0x207E] == 0xBA


def interrupt(entry, r, stack):
    mem = {a: rng.randrange(256) for a in area}
    prev = (r.copy(), stack.copy(), mem.copy())
    frame(entry, entry + 52, r, stack, mem)
    assert len(stack) == len(prev[1]) + 19
    # Remplacer le corps de la routine par des modifications arbitraires.
    # Les drapeaux et la mémoire extérieure à cette zone ne sont pas simulés ici.
    r[:] = rng.randbytes(8)
    for a in area:
        mem[a] = rng.randrange(256)
    frame(0x204A, 0x207E, r, stack, mem)
    assert (r, stack, mem) == prev


for entry in (0x1FD1, 0x2013):
    for _ in range(1000):
        interrupt(entry, list(rng.randbytes(8)), list(rng.randbytes(rng.randrange(8))))
print(
    "2 000 restaurations de contexte modélisées : pile, huit registres et onze octets conformes."
)


def restore(image, status, lo, hi, live=57, first=165, hook=None):
    m = {0xEDEC: lo, 0xEDED: hi, 0xED6F: 0, 0xEE49: 0}
    return run(
        image,
        (0x2957 if image is v11 else 0x2958),
        0x299C,
        m,
        0,
        status=status,
        live=live,
        initial1=first,
        hook=hook,
    ), m


def boot(status, lo, hi, hook=None, guard=True):
    m = {0xEDEC: lo, 0xEDED: hi, 0xED6F: v15[0x3F76] if guard else 0, 0xEE49: 0}
    res = run(v15, 0x2957, 0x299C, m, 0, status=status, hook=hook)
    return res, m


def led(m, hook=None):
    return run(v15, 0x3390, 0x33BC, m, 0, hook=hook)


for a in range(256):
    for b in range(256):
        for status in (0, 1):
            ref, _ = restore(stock, status, a, b)
            actual, m = boot(status, a, b)
            assert actual == ref and m[0xED6F] == 128
            assert display(m) == (a if status and a <= 100 and a + b == 255 else None)
            n = m.copy()
            run(stock, 0x3390, 0x33BC, n, 0)
            led(m)
            assert m == n | {0xED6F: 1}
print("131 072 restaurations et états finaux du voyant conformes")


def sequence(status, a, b, hook=None):
    _, m = boot(status, a, b, hook)
    led(m, hook)
    return m


count = 0
for status, a, b in [(0, 18, 0), (1, 18, 237), (1, 0, 0), (1, 255, 0)]:
    trace = []
    ref = sequence(status, a, b, lambda pc, r, st, m: trace.append((pc, m[0xED6F])))
    for idx, (pc, flag) in enumerate(trace):
        if flag != 128:
            continue
        for early in (0, 17, 18, 19, 79, 100, 255):
            seen = []

            def inject(pos, r, st, m):
                if len(seen) == idx:
                    measure(v15, m, early, 0)
                seen.append(pos)

            m = sequence(status, a, b, inject)
            assert m == ref | {0xEED7: 0}
            measure(v15, m, 79, 0)
            assert display(m) == 79 and m[0xED6F] == 0
            count += 1
print(count, "injections avant libération, puis estimation 79 acceptée")


# Modèle fonctionnel indépendant, sans appel au filtre V15.
def reference15(m, v, mode):
    m[0xEED7] = mode
    f = m[0xED6F]
    if v > 100 or f == 128:
        return
    old = display(m)
    if f in (1, 3) and v == old:
        m[0xED6F] = f + 2
    elif f in (1, 3, 5):
        m[0xED6F] = 0
        m[0xEDEC], m[0xEDED] = v, 0
    elif old is None or (v > old if mode else v < old):
        m[0xEDEC], m[0xEDED] = v, 0
    x = display(m)
    m[0xEE49] = 1 if x >= 50 else 3 if x >= 20 else 2


# Vérifier l'équivalence à la sortie du bloc de masquage.
for x in range(256):
    for j in range(16):
        m = {0xF150 + i: rng.randrange(256) for i in range(4)}
        m[0xF152] = x

        def seed(pc, r, stack, mem):
            if pc == 0x1360:
                r[:] = [(j * 29 + q * 11 + x) % 256 for q in range(8)]
                stack.extend([77, 32])

        a = run(stock, 0x1360, 0x138B, m.copy(), 0, hook=seed)
        b = run(v15, 0x1360, 0x138B, m.copy(), 0, hook=seed)
        assert a == b, (a, b)
print("4 096 comparaisons des registres et de la pile au point 138B")

count = 0
for old in [*range(101), 255]:
    for mode in (0, 1):
        for flag in (0, 1, 3, 5, 8, 128):
            for v in range(256):
                m = standby(old)
                m[0xED6F] = flag
                if old == 255:
                    m[0xEDED] = 255
                n = m.copy()
                reference15(n, v, mode)
                measure(v15, m, v, mode)
                assert m == n, (old, mode, flag, v, m, n)
                count += 1
print(count, "transitions conformes")


def cycle(m, values, mode=0):
    consumed = 0
    for v in values:
        f = m[0xED6F]
        measure(v15, m, v, mode)
        consumed += int(f in (1, 3, 5) and m[0xED6F] == 0)
    assert consumed <= 1
    return display(m), consumed


count = 0
for old in range(101):
    ref = sequence(1, old, 255 - old)
    for mode in (0, 1):
        for new in range(101):
            for repeats in range(4):
                expected = (
                    new if repeats < 3 else (max(old, new) if mode else min(old, new))
                )
                # Avec moins de trois entrées égales, le compteur peut rester actif.
                val, used = cycle(ref.copy(), [old, 255] * repeats + [new], mode)
                assert val == expected and used == int(new != old or repeats >= 2)
                count += 1
print(count, "séquences avec zéro à trois répétitions")
for values in ([18, 79], [18, 18, 79], [18, 18, 18, 79], [17, 79], [18, 18, 79, 95]):
    print(values, cycle(sequence(1, 18, 237), values))


def stop(m):
    return run(v15, 0x13A8, 0x13B2, m, 0)


for flag in (0, 1, 3, 5, 8, 128):
    for active in (0, 1):
        for start, end in [(0x12F7, 0x130D), (0x13A8, 0x13B2)]:
            m = standby(18, active)
            m[0xED6F] = flag
            n = m.copy()
            # V14 utilise 2 en veille et 101 au lieu de 3 ou 5.
            n[0xED6F] = {8: 2, 3: 101, 5: 101}.get(flag, flag)
            a = run(v14, start, end, n, 0)
            b = run(v15, start, end, m, 0)
            expected = flag
            if start == 0x13A8 and active and flag != 128:
                expected = 8
            if start == 0x12F7 and not active and flag == 8:
                expected = 1
            n[0xED6F] = expected
            assert (a, n) == (b, m), (flag, active, a, b, n, m)
print("24 contrôles arrêt et réveil")
count = 0
for args in [(0, 18, 0), (1, 18, 237), (1, 0, 0), (1, 255, 0)]:
    trace = []
    ref = sequence(*args, lambda pc, r, st, m: trace.append((pc, m[0xED6F])))
    for idx, (pc, flag) in enumerate(trace):
        if flag != 128:
            continue
        for restart in (False, True):
            seen = []

            def interrupt_stop(pos, r, st, m):
                if len(seen) == idx:
                    m[0xEDE3] = 1
                    stop(m)
                    assert m[0xED6F] == 128 and m[0xEDE3] == 0
                    if restart:
                        wake(v15, m)
                    before = m.copy()
                    measure(v15, m, 17, 0)
                    assert m == before | {0xEED7: 0} and m[0xED6F] == 128
                seen.append(pos)

            m = sequence(*args, interrupt_stop)
            assert all(m[k] == v for k, v in ref.items())
            if not restart:
                wake(v15, m)
            assert m[0xED6F] == 1
            assert cycle(m, [18, 18, 79] if args == (1, 18, 237) else [79]) == (79, 1)
            count += 1
print(count, "arrêts injectés pendant le verrou avec reprise avant ou après libération")
