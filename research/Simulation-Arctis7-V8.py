"""Test V8 hors ligne, Python 3.10+. Exécuter avec python Simulation-Arctis7-V8.py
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


def run(fw, start, end, m, val):
    r = [0] * 8
    r[5] = val
    stack = []
    r[6] = 0x73
    z = c = None
    pc = start
    for _ in range(100):
        if pc == end:
            if start in (0x12F7, 0x13A8):
                return (pc, r, stack)
            return
        x = fw[pc]
        k = x & 7
        pc += 1
        n = fw[pc]
        addr = n + fw[pc + 1] * 256
        if x == 0x86:
            stack.append(r[6])
            continue
        if x == 0x8E:
            r[6] = stack.pop()
            continue
        if x == 0xB9:
            assert stack == [] and r[6] == 0x73
            return (None, r, stack)
        if x == 0xBC:
            pc = addr - 0xADF9
            continue
        if x in (0x90, 0x91, 0x98, 0x99):
            cond = c if x in (0x99, 0x91) else z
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
            pc += 2
        elif x <= 7:
            r[k] = (r[k] + 1) & 255
        else:
            if x == 0x40:
                r[0] = (r[0] - 1) & 255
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
            elif x in (0x79, 0x7A):
                c = r[0] >= r[k]
                z = r[0] == r[k]
                continue
            elif x == 0x4C:
                v = r[0] - r[4] - (not c)
                r[0] = v & 255
            elif x in (0x15, 0x16):
                r[0] = r[k]
            elif x == 0x76:
                r[6] = r[0]
            elif x == 0x74:
                r[4] = r[0]
            else:
                raise Exception(hex(pc - 1), hex(x))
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
    run(fw, 0x2960, 0x299C, m, 0)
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


# V8. Assemblage local dans une copie volatile. Aucun export de l'image.
v8 = bytearray(v5)


def jump(t):
    return bytes([0xBC]) + (t + 0xADF9).to_bytes(2, "little")


def put(a, b, data):
    assert len(data) == b - a, (hex(a), len(data), b - a)
    v8[a:b] = data


H = bytes.fromhex
# Validation, comparaison avec 1, consommation du seul état 1.
put(0x24EC, 0x24FD, H("e1 65 15 79 99 67 e8 6f ed 40 90 05 c8 6f ed 98 1e"))
# Comparaison des pourcentages valides sur un octet.
put(0x24FD, 0x250F, H("e9 ec ed 15 79 e8 d7 ee 99 04 90 1b 98 10 98 17 90 0c"))
# Arrêt réellement exécuté. Reprendre avant l’appel suivant.
put(0x13AF, 0x13B2, jump(0x250F))
put(0x250F, 0x251B, H("c8 e3 ed 00 00 c8 6f ed 28") + jump(0x13B2))
# Seuils 50 et 20 ; ne pas afficher un code inconnu comme charge élevée.
led = H(
    "e8 ec ed e1 65 79 99 2d e1 32 79 91 04 e0 01 90 0b e1 14 79 91 04 e0 03 90 02 e0 02 c8 49 ee 28"
) + jump(0x2559)
entry = 0x2524 + len(led)
put(0x2524, entry, led)
# Transition allumé : réarmer si le bit 1 du marqueur est posé.
put(0x1306, 0x1309, jump(entry))
w = H("c8 dd ed e8 6f ed 61 98 03 ce 6f ed") + jump(0x1309)
put(entry, entry + len(w), w)
assert entry + len(w) <= 0x2559
assert len(v8) == len(stock)


def on(m):
    return wake(v8, m)


def off(m):
    return run(v8, 0x13A8, 0x13B2, m, 0)


def verify(ref, m):
    expected = ref.m.copy()
    if ref.stopped:
        expected[0xED6F] = 2
    assert expected == m, (expected, m)


for st in range(256):
    a = standby(18, st)
    b = a.copy()
    assert off(a) == run(stock, 0x13A8, 0x13B2, b, 0)
    if st:
        b[0xED6F] = 2
    assert a == b
    assert on(a) == wake(stock, b)
    if st:
        b[0xED6F] = 1
    assert a == b
print("256 états comparés sur les prologues d’arrêt et de reprise")
for old in range(101):
    for mode in range(2):
        for flag in (0, 1, 2):
            m = standby(old)
            m[0xED6F] = flag
            for v in range(256):
                n = m.copy()
                y = measure(v8, n, v, mode)
                if v > 100:
                    assert n == m | {0xEED7: mode}
                    continue
                target = v if flag == 1 else (max if mode else min)(old, v)
                assert y == target, (old, v, flag, mode, y)
                assert n[0xEE49] == (1 if y >= 50 else 3 if y >= 20 else 2), (
                    old,
                    v,
                    flag,
                    mode,
                    n,
                )
                assert n[0xED6F] == (2 if flag == 2 else 0)
print("155 136 contrôles de la jauge et de ses seuils")
# L'état interne du candidat est porté par les octets de la copie.
# La classe Cycle sert exclusivement de référence V7.
count = 0
for x in range(101):
    for y in range(101):
        for mode in (0, 1):
            for early in (False, True):
                c = Cycle(18)
                m = init(18, 237, 0)
                m[0xEDE3] = 0
                if early:
                    c.power_on()
                    on(m)
                for v in (255, x):
                    c.sample(v, mode)
                    measure(v8, m, v, mode)
                    verify(c, m)
                for state in [m, c.m]:
                    run(stock, 0x11BF, 0x11C3, state, 0)
                c.power_off()
                off(m)
                verify(c, m)
                c.power_on()
                on(m)
                verify(c, m)
                c.power_on()
                on(m)
                verify(c, m)
                c.sample(y, mode)
                measure(v8, m, y, mode)
                verify(c, m)
                c.power_off()
                off(m)
                verify(c, m)
                c.sample(x, mode)
                measure(v8, m, x, mode)
                verify(c, m)
                c.power_on()
                on(m)
                verify(c, m)
                for v in [101, y]:
                    c.sample(v, mode)
                    measure(v8, m, v, mode)
                    verify(c, m)
                assert c.accepted == 2
                count += 1
print(count, "séquences concordantes avec la V7")
m = init(18, 237, 0)
m[0xEDE3] = 0
assert measure(v8, m, 79, 0) == 79
on(m)
assert measure(v8, m, 85, 0) == 79
off(m)
on(m)
assert measure(v8, m, 255, 0) == 79 and measure(v8, m, 91, 0) == 91
print("18 -> 79 -> 79, puis 91 après un arrêt et une reprise")
for a, b in [(18, 18), (255, 0)]:
    m = init(a, b, 0)
    m[0xEDE3] = 1
    off(m)
    measure(v8, m, 255, 0)
    assert display(m) is None
    on(m)
    assert measure(v8, m, 79, 0) == 79
print("Reprise après sauvegarde incohérente vérifiée")
