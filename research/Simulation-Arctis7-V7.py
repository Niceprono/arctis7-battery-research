"""Test V7 hors ligne, Python 3.10+. Exécuter avec python Simulation-Arctis7-V7.py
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
            if x == 0x51:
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
for a in range(256):
    for b in range(256):
        m = init(a, b, 0)
        good = a <= 100 and a + b == 255
        assert display(m) == (a if good else None)
        assert save(m) == ((a, 255 - a) if good else None)
        if not good:
            assert m[0xEDEC] == m[0xEDED] == 255
print("65 536 paires de sauvegarde vérifiées")
for old in [*range(101), 255]:
    for flag in [0, 1]:
        for mode in [0, 1]:
            m = init(old, 255 - old, flag)
            for val in range(101, 256):
                before = m.copy()
                measure(fw, m, val, mode)
                assert m == before | {0xEED7: mode}
            for v in range(101):
                n = m.copy()
                got = measure(fw, n, v, mode)
                assert got == v and display(n) == v and n[0xED6F] == 0
                assert n[0xEE49] == (1 if v >= 50 else 3 if v >= 20 else 2)
                assert save(n) == (v, 255 - v)
print("63 240 lectures invalides et 41 208 reprises vérifiées")
for old in range(101):
    for v in range(101):
        for mode in (0, 1):
            n = init(old, 255 - old, 0)
            measure(fw, n, old, mode)
            orig = n.copy()
            measure(stock, orig, v, mode)
            assert measure(fw, n, v, mode) == (max if mode else min)(old, v)
            assert n == orig
print("20 402 comparaisons ultérieures conformes au modèle d’origine")
for a, b in [(18, 237), (18, 18), (255, 0)]:
    m = init(a, b, 0)
    result = []
    for v in [255, 101, 79, 78, 85]:
        measure(fw, m, v, 0)
        result.append(display(m) if display(m) is not None else "inconnu")
    print((a, b), result)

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


def reproduce():
    prev = init(18, 237, 0)
    prev[0xEDE3] = 0
    measure(v6, prev, 79, 0)
    wake(v6, prev)
    print("V6 après 79 puis 85 hors charge", measure(v6, prev, 85, 0))
    assert display(prev) == 85
    cur = Cycle(18)
    assert cur.sample(79) == 79
    cur.power_on()
    assert cur.sample(85) == 79 and cur.accepted == 1
    print("V7 après 79 puis 85 hors charge", display(cur.m))
    cur.power_off()
    cur.power_off()
    cur.sample(78)
    cur.power_on()
    cur.power_on()
    assert cur.sample(255) == 78 and cur.sample(91) == 91 and cur.accepted == 2
    print("V7 après arrêt, réveil, mesure invalide puis 91", display(cur.m))


reproduce()
count = 0
for x in range(101):
    for y in range(101):
        for mode in (0, 1):
            for before in (False, True):
                c = Cycle(18)
                if before:
                    c.power_on()
                assert c.sample(255, mode) == 18
                assert c.sample(x, mode) == x
                # Mise à zéro d'initialisation, sans exécuter la routine d’arrêt.
                run(stock, 0x11BF, 0x11C3, c.m, 0)
                c.power_off()  # retour anticipé car déjà à zéro
                c.power_on()
                c.power_on()
                assert c.sample(y, mode) == (max if mode else min)(x, y)
                assert c.accepted == 1
                c.power_off()
                assert c.stopped
                c.sample(x, mode)
                assert c.accepted == 1
                c.power_on()
                assert c.m[0xED6F] == 1
                c.sample(101, mode)
                c.power_on()
                assert c.sample(y, mode) == y and c.accepted == 2
                count += 1
print(count, "séquences avec deux ordres de démarrage et réveil distinct validées")
# Arrêt avant la première estimation et plusieurs cycles sans restauration.
c = Cycle(18)
c.power_on()
for i in range(101):
    c.power_off()
    c.sample(255)
    c.power_on()
    assert c.sample(i) == i and c.accepted == i + 1
print("101 cycles consécutifs validés")
# Sans aucun signal, le modèle ne peut pas deviner le réveil.
assert c.sample(18) == 18 and c.sample(79) == 18
print("Limite confirmée : sans transition observée, 18 reste à 18.")
