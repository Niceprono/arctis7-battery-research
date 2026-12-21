"""Arctis 7 2019, Windows. Sans --test, aucune action PnP."""

import ctypes as ct
import re
import runpy
import subprocess
import sys
import time
from pathlib import Path

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here / "Test-charge-murale.py"))
cfg = ct.WinDLL("cfgmgr32.dll")
log = None


def note(*args):
    msg = time.strftime("%H:%M:%S") + "  " + " ".join(map(str, args))
    print(msg, flush=True)
    if log:
        print(msg, file=log, flush=True)


def receiver():
    # CM_GETIDLIST_FILTER_PRESENT, uniquement les instances présentes.
    size = ct.c_ulong()
    if cfg.CM_Get_Device_ID_List_SizeW(ct.byref(size), None, 0x100):
        raise RuntimeError("Liste des périphériques indisponible.")
    buf = ct.create_unicode_buffer(size.value)
    if cfg.CM_Get_Device_ID_ListW(None, buf, size.value, 0x100):
        raise RuntimeError("Liste USB modifiée. Relance le test.")
    ids = buf[:].upper().split("\0")
    if any(x.startswith("USB\\VID_1038&PID_12AE\\") for x in ids):
        raise RuntimeError("Le casque doit rester débranché du PC.")
    match = [
        x for x in ids if re.fullmatch(r"USB\\VID_1038&PID_12AD\\[A-Z0-9&_.-]+", x)
    ]
    if len(match) != 1:
        raise RuntimeError("Il faut un seul récepteur Arctis 7 2019 connecté.")
    return match[0]


def restart(target):
    # Kernel-PnP 225 pendant le premier essai, puis code 3010.
    folder = ct.create_unicode_buffer(1024)
    if not 0 < ct.windll.kernel32.GetSystemDirectoryW(folder, 1024) < 1024:
        raise RuntimeError("Répertoire système introuvable.")
    tasks = subprocess.check_output(
        [str(Path(folder.value) / "tasklist.exe"), "/FO", "CSV", "/NH"],
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if b"steelseriesengine.exe" in tasks.lower():
        raise RuntimeError("SteelSeries Engine est actif. Il a bloqué le premier essai. Aucun redémarrage lancé.")
    if receiver() != target:
        raise RuntimeError("Le récepteur a changé.")
    # Seul PnPUtil est élevé. L'argument validé est transmis sans shell à PnPUtil.
    ps = r"""$ErrorActionPreference='Stop'
    $p=Start-Process -FilePath "$env:SystemRoot\System32\pnputil.exe" -Verb RunAs -ArgumentList @('/restart-device','TARGET') -PassThru -Wait -WindowStyle Hidden
    exit $p.ExitCode""".replace("TARGET", target)
    folder = ct.create_unicode_buffer(1024)
    if not 0 < ct.windll.kernel32.GetSystemDirectoryW(folder, 1024) < 1024:
        raise RuntimeError("Répertoire système introuvable.")
    return subprocess.Popen(
        [
            str(Path(folder.value) / "WindowsPowerShell/v1.0/powershell.exe"),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps,
        ],
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def monitor(target, proc):
    deadline = time.monotonic() + 75
    last = None
    off = on = 0
    lost = back = False
    usb_absent = False
    while time.monotonic() < deadline:
        code = proc.poll()
        if code == 3010:
            raise RuntimeError("Windows demande un redémarrage du PC. Vérifie le son. Aucun redémarrage du PC lancé.")
        if code is not None and code != 0:
            raise RuntimeError(
                f"Redémarrage non confirmé, code {code}. Pas de nouvelle tentative automatique."
            )
        if api["hid"].enumerate(0x1038, 0x12AE):
            raise RuntimeError("Casque détecté en USB. Comparaison annulée.")
        present = any(
            x["usage_page"] == 0xFF43 and x["usage"] == 514
            for x in api["hid"].enumerate(0x1038, 0x12AD)
        )
        if not present:
            if not usb_absent:
                note("Interface de contrôle absente.")
            usb_absent = True
            on = off = 0
            last = None
            time.sleep(0.08)
            continue
        if not usb_absent and code is None:
            time.sleep(0.08)
            continue
        try:
            d = api["ouvrir"]()
            try:
                state = api["lecture"](d, 0x14)
            finally:
                d.close()
            label = f"Réponse radio 06 14 {state:02X}"
        except (RuntimeError, OSError):
            state = None
            label = "Interface absente ou sans réponse"
        if label != last:
            note(label)
            last = label
        off = off + 1 if state == 1 else 0
        on = on + 1 if state == 3 else 0
        if off >= 3:
            lost = True
        if lost and on >= 3:
            back = True
        if code == 0 and on >= 12 and receiver() == target:
            note("Redémarrage accepté par Windows. Récepteur accessible.")
            note(
                "Perte puis reprise radio observées."
                if back
                else "Coupure radio non confirmée."
            )
            return
        time.sleep(0.1)
    raise RuntimeError(
        "Pas de retour stable sous 75 s. Vérifie le récepteur et la liaison. Aucun second redémarrage lancé."
    )


def main(test):
    target = receiver()
    note("Récepteur USB composite 1038:12AD identifié.")
    if not test:
        note("Vérification seule. Aucun redémarrage.")
    else:
        print(
            "Réservé au voyant rouge après une recharge complète. Laisse le casque allumé sans câble."
        )
        print(
            "Le son et le micro peuvent se couper. Ferme les appels et attends la fin de toute mise à jour."
        )
        if (
            input(
                "Voyant rouge après recharge ? Tape ROUGE pour mesurer et autoriser un redémarrage unique. "
            )
            .strip()
            .upper()
            != "ROUGE"
        ):
            note("Annulé avant redémarrage.")
            return
    before = api["mesure"]()
    note("Avant", before, "%")
    if not test:
        return
    if before >= 50:
        note("Jauge déjà à 50 % ou plus. Aucun redémarrage.")
        return
    note("Accepte la demande Windows pour PnPUtil. Le casque reste allumé, sans câble.")
    monitor(target, restart(target))
    readings = []
    start = time.monotonic()
    for delay in (1, 10, 30):
        time.sleep(max(0, start + delay - time.monotonic()))
        if receiver() != target:
            raise RuntimeError("Le récepteur a changé.")
        readings.append(api["mesure"]())
        note("Après reconnexion", delay, "s", readings[-1], "%")
    color = (
        input("Couleur du voyant maintenant (rouge, jaune, vert) ? ").strip().lower()
    )
    note("Voyant", color if color in ("rouge", "jaune", "vert") else "inconnu")
    if min(readings[-2:]) > before + 2:
        note(
            "Hausse observée sur les deux dernières mesures. Cela ne prouve pas la cause ni la charge réelle."
        )
    else:
        note("Pas de hausse durable de plus de 2 points.")
    note("Comparaison terminée. Aucun autre redémarrage.")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--test"]:
            path = here / time.strftime("Essai-Arctis-%Y%m%d-%H%M%S.txt")
            log = path.open("x", encoding="utf8")
            print("Journal", path)
            main(True)
        elif not sys.argv[1:]:
            main(False)
        else:
            raise RuntimeError("Arguments non reconnus.")
    except (OSError, RuntimeError, KeyboardInterrupt, EOFError) as exc:
        note("Essai interrompu.", exc)
    finally:
        if log:
            log.close()
