"""Mesure à la demande, Arctis 7 2019, Windows et Python 3.14.
Uniquement les demandes documentées de connexion et de niveau, sans réglage.
Dépendance Python : hidapi.
"""

import sys
import time
from pathlib import Path


import hid


def lecture(d, commande):
    if commande not in (0x14, 0x18):
        raise ValueError()
    paquet = bytes([6, commande])
    d.write(paquet)
    fin = time.monotonic() + 1.2
    while time.monotonic() < fin:
        r = bytes(d.read(31, 200))
        if len(r) >= 3 and r[:2] == paquet:
            return r[2]
    raise RuntimeError("Récepteur sans réponse. Réessaie dans quelques secondes.")


def sans_pc():
    if hid.enumerate(0x1038, 0x12AE):
        raise RuntimeError(
            "Débranche le câble du casque côté PC pour isoler la charge murale."
        )


def ouvrir():
    sans_pc()
    interfaces = [
        h
        for h in hid.enumerate(0x1038, 0x12AD)
        if h["usage_page"] == 0xFF43 and h["usage"] == 514
    ]
    if len(interfaces) != 1:
        raise RuntimeError("Il faut un seul récepteur Arctis 7 2019 branché au PC.")
    d = hid.device()
    d.open_path(interfaces[0]["path"])
    return d


def mesure():
    d = ouvrir()
    try:
        valeurs = []
        for _ in range(3):
            if lecture(d, 0x14) != 3:
                raise RuntimeError(
                    "Casque hors liaison. Allume-le et attends sa connexion."
                )
            time.sleep(0.1)
            v = lecture(d, 0x18)
            sans_pc()
            if lecture(d, 0x14) != 3:
                raise RuntimeError("Liaison interrompue pendant la lecture.")
            if v > 100:
                raise RuntimeError("Valeur hors plage. Aucune conclusion possible.")
            valeurs.append(v)
            time.sleep(0.45)
        print(time.strftime("%H:%M:%S"), "Niveaux rapportés", valeurs)
        if max(valeurs) - min(valeurs) > 2:
            raise RuntimeError("Jauge instable. Attends puis recommence.")
        return sorted(valeurs)[1]
    finally:
        d.close()


def attendre(actif):
    d = ouvrir()
    try:
        fin = time.monotonic() + 60
        compte = 0
        while time.monotonic() < fin:
            sans_pc()
            etat = lecture(d, 0x14)
            ok = etat == 3 if actif else etat != 3
            compte = compte + 1 if ok else 0
            if compte >= 3:
                return
            time.sleep(0.5)
        raise RuntimeError(
            "Transition radio non observée en une minute. Test incomplet."
        )
    finally:
        d.close()


def pause(msg):
    if input(msg + " [Entrée ou q pour quitter] ").strip().lower() == "q":
        raise SystemExit
    sans_pc()


def bilan(avant, apres, fin, vert):
    if min(apres, fin) <= avant + 2:
        return "La hausse ne persiste pas clairement après rallumage."
    if abs(fin - apres) > 2 or fin < 50 or not vert:
        return "Hausse visible, mais la correction du voyant et du niveau reste incertaine."
    return "Voyant vert et niveau remonté après rallumage pour cet essai. La capacité réelle reste inconnue."


def test():
    print("À utiliser si le voyant reste rouge après une charge longue.")
    print(
        "Laisse le récepteur branché. Ne relie jamais le casque au PC pendant cet essai."
    )
    pause("Allume le casque sans câble et attends la connexion radio.")
    avant = mesure()
    if avant >= 50:
        print("Jauge déjà à 50 % ou plus. Impossible de reproduire la jauge basse.")
        return
    pause(
        "Branche le casque allumé au chargeur mural. Attends 10 secondes, débranche-le et attends la liaison."
    )
    apres = mesure()
    if apres <= avant + 2:
        pause(
            "Éteins le casque, branche-le au chargeur mural puis allume-le. Attends 10 secondes, débranche-le et attends la liaison."
        )
        apres = mesure()
    if apres <= avant + 2:
        print("Aucune hausse nette. Ce test ne mesure pas la charge réelle.")
        return
    print("Éteins le casque sans câble maintenant et attends le signal pour rallumer.")
    attendre(False)
    print("Liaison inactive. Patiente 5 secondes.")
    time.sleep(5)
    print("Rallume le casque sans câble maintenant.")
    attendre(True)
    time.sleep(4)
    fin = mesure()
    vert = input("Le voyant est-il vert après rallumage ? (o/n) ").strip().lower() in (
        "o",
        "oui",
    )
    sans_pc()
    print("Avant", avant, "% | Après", apres, "% | Après rallumage", fin, "%")
    print(bilan(avant, apres, fin, vert))


if __name__ == "__main__":
    try:
        test()
    except (RuntimeError, OSError) as e:
        print(e)
    input("Entrée pour fermer. ")
