# Arctis 7 2019 — jauge bloquée après recharge sur secteur

Un casque chargé sur secteur pendant qu’il était éteint affichait encore un voyant rouge et 18 % par radio malgré plusieurs heures d’autonomie. Un bref branchement au PC a fait remonter la jauge à 79 %. Le but est de corriger l’affichage sans avoir à brancher le casque au PC.

**État du projet** — Aucun flash effectué. La V15 reste un prototype hors ligne. Aucune méthode de récupération autonome n’est confirmée sur cet exemplaire.

## Pour reprendre l’enquête

Lire d’abord la [synthèse pour Gemini](GEMINI.md), puis le [journal des essais réels](docs/Essais.md). Les conclusions les plus récentes sur le transport sont dans [Transport USB et HID](docs/Transport-64-263.md). Les anciens bilans restent dans [l’historique](docs/Arctis7-analyse.md) et peuvent être dépassés.

| Élément | Emplacement |
|---|---|
| Analyse de GG et de la DLL | [GG 12AE](docs/Analyse-GG-12AE.md) et [HandleAvneraCmd](docs/HandleAvneraCmd-12AE.md) |
| Modèle expérimental et tests successifs | [research](research/), dont [Audit V15](research/Audit-V15.py) |
| Format du candidat V15 | [Vérification](docs/Verification-V15.md) |
| Outils de diagnostic | [tools](tools/) |
| Extension cumulative pour [Avnera Dongle Rescue](https://github.com/9acker/avnera-dongle-rescue) | [Patch de diagnostic](patches/Avnera-RX-layout.patch) |

## Utilisation

Python 3.14 sous Windows a été utilisé pour les essais. Lancer les commandes depuis la racine du dépôt. Les deux premières utilisent la bibliothèque standard. La dernière lit le firmware officiel de GG à son emplacement Windows d’origine et travaille uniquement en mémoire.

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
