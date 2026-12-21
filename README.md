# Arctis 7 2019 — jauge bloquée après recharge sur secteur

Un casque chargé sur secteur pendant qu’il était éteint affichait encore un voyant rouge et 18 % par radio malgré plusieurs heures d’autonomie. Un bref branchement au PC a fait remonter la jauge à 79 %. Le but est de corriger l’affichage sans avoir à brancher le casque au PC.

**État du projet** — **Résolu et validé sur matériel réel.** Le protocole USB/HID complet (`1038:12AE` ↔ `170D:0101` `Avnera AV6302`), l'autonomie du bootloader ROM `170D:0101` et la formule du checksum 8 bits de `clientRun` (`0x0D66`) ont été confirmés sur le casque. Un **correctif chirurgical v2 (`0x24EC..0x2558`, seul bloc `0x2000..0x2FFF` réécrit)** a été flashé, relu intégralement (`4096/4096`) et confirmé fonctionnel (son, liaison radio et LED verte clignotante). Voir [Protocole de flash RX et correctif v2](docs/Protocole-Flash-RX-et-Correctif.md).

## Pour reprendre l’enquête ou reproduire la procédure

Commencer par [Protocole de flash RX et correctif v2](docs/Protocole-Flash-RX-et-Correctif.md) et le [journal des essais réels](docs/Essais.md). Les anciens bilans et prototypes `V3`–`V15` restent archivés à titre historique.

| Élément | Emplacement |
|---|---|
| **Protocole AV6302, checksum `0x0D66` et correctif v2 (final)** | [Protocole-Flash-RX-et-Correctif.md](docs/Protocole-Flash-RX-et-Correctif.md) |
| **Outils de diagnostic, audit et flash ciblé** | [arctis7_rx_probe.py](tools/arctis7_rx_probe.py), [arctis7_rx_patch_audit.py](tools/arctis7_rx_patch_audit.py), [arctis7_rx_flash_block.py](tools/arctis7_rx_flash_block.py) |
| Synthèse initiale et analyse de GG / DLL | [GEMINI.md](GEMINI.md), [GG 12AE](docs/Analyse-GG-12AE.md), [HandleAvneraCmd](docs/HandleAvneraCmd-12AE.md) |
| Historique des prototypes (archivé) | [research](research/), dont [Audit V15](research/Audit-V15.py) et [Verification-V15](docs/Verification-V15.md) |
| Extension de diagnostic pour [Avnera Dongle Rescue](https://github.com/9acker/avnera-dongle-rescue) | [Patch de diagnostic](patches/Avnera-RX-layout.patch) |

## Utilisation

Python 3.10+ sous Windows (testé avec Python 3.14). Les nouveaux outils `arctis7_rx_*.py` utilisent uniquement la bibliothèque standard et `ctypes` (aucune dépendance externe) :

```powershell
# Lecture seule : état GG/HID, aller-retour bootloader et sauvegarde EEPROM 64 Ko
python tools/arctis7_rx_probe.py status
python tools/arctis7_rx_probe.py probe --trace
python tools/arctis7_rx_probe.py dump --out arctis7_rx_eeprom_64k.bin

# Hors ligne : audit exhaustif (208 896 transitions) et export des blocs 4 Ko
python tools/arctis7_rx_patch_audit.py --dump arctis7_rx_eeprom_64k.bin --out-dir .

# Flash / restauration ciblés du seul bloc 0x2000..0x2FFF (relecture intégrale incluse)
python tools/arctis7_rx_flash_block.py flash --confirm FLASHER
python tools/arctis7_rx_flash_block.py restore --confirm FLASHER
```

Anciennes commandes de diagnostic (conservées pour reproductibilité) :

```powershell
python tools/Capacites-HID-RX.py
python tools/rxinfo.py
python research/Audit-V15.py
```

Les scripts de recherche historiques ont été conservés pour retracer les décisions. Certains dépendent de fichiers locaux absents. Aucun firmware, binaire constructeur, journal brut ni fichier de capture n’est distribué. Les chemins dans les rapports font référence à l’espace de travail d’origine.

- **Hors ligne** — `efinfo.py` lit un fichier local. `rxlayout.py` contrôle aussi la version de la DLL installée. `Controle-V15-USB.py` exige une image V15 locale non incluse et interroge les descripteurs USB.
- **Lecture HID** — `Capacites-HID-RX.py` consulte les capacités Windows. `rxinfo.py` demande les descripteurs standard. `Diagnostic-HID-RX.py` écoute par défaut et son option `--feature` effectue une lecture HID ponctuelle.
- **Essais radio** — `Test-charge-murale.py` interroge le récepteur. `Recepteur-Arctis.py` mesure uniquement par défaut. Son option `--test` peut redémarrer le récepteur, couper le son et le micro et demander les droits administrateur. L’essai avec GG actif a nécessité un rebranchement physique. Ces scripts et le diagnostic HID utilisent `hidapi` (version locale 0.16.0).
- **Patch** — Extension non officielle et cumulative qui ajoute `ef-info`, `rx-info`, `rx-check`, `rx-layout`. L’application du patch et les commandes isolées ont été contrôlées sur une copie de la CLI. Aucune installation de l’outil complet ni fonction de flash RX.

Le dépôt n’est affilié ni à SteelSeries ni aux auteurs d’Avnera Dongle Rescue. Les documents et outils ne constituent pas une procédure d’installation.
