# Arctis 7 2019 — jauge bloquée après recharge sur secteur

**Testé sur un seul SteelSeries Arctis 7 édition 2019, casque RX `1038:12AE`, révision `0119`, firmware `1.19.0.0`.** Ce projet indépendant documente une réparation expérimentale sous Windows. Une écriture incompatible ou interrompue peut rendre le casque inutilisable. Aucune récupération n’est garantie.

> **English** · Battery LED stuck on red after charging with the headset switched off? This case study documents a firmware fix tested on one Arctis 7 (2019) RX, USB `1038:12AE`, firmware `1.19.0.0`. Do not run these tools on the transmitter or other models. Flashing can brick the device. Keep EEPROM backups private.

## Pourquoi le voyant restait rouge

Après une recharge sur secteur, casque éteint, le récepteur indiquait toujours 18 % malgré plusieurs heures d’autonomie. Un bref branchement du casque au PC a fait remonter la jauge à 79 %. Le filtre d’origine pouvait rejeter une hausse de l’estimation quand le casque ne détectait plus le chargeur.

Le correctif **v2** accepte une hausse d’au moins 15 points hors charge et plafonne les valeurs de 101 à 254 à 100 %. Les petites hausses restent filtrées. Le correctif agit sur l’affichage et ne mesure pas la capacité réelle de la batterie.

**Résultat observé** — Les 4 096 octets du bloc réécrit ont été relus et vérifiés. Une fois le câble retiré, le son et la liaison radio fonctionnaient et le voyant clignotait en vert. Le [journal des essais](docs/Essais.md) distingue les observations sur le casque des tests logiciels. Il ne documente pas de série de cycles complets de recharge sur secteur après correction.

## Est-ce utile pour un autre casque ?

| Matériel | Ce qu’on peut reprendre |
|---|---|
| Même casque et même version | Comparer les symptômes et vérifier la révision et le contenu du firmware avant d’envisager une intervention. Un identifiant USB seul ne suffit pas. |
| Récepteur radio TX `1038:12AD` | Observer la jauge transmise. Le correctif concerne uniquement le casque RX. |
| Autre version, autre SteelSeries ou autre marque | Reprendre la méthode de diagnostic ci-dessous. Aucune compatibilité des scripts, des adresses mémoire ou du correctif n’a été établie, même si le mode de démarrage affiche `170D:0101`. |

**Diagnostic sans écriture** — Si l’autonomie reste normale, relever la couleur du voyant et le pourcentage dans le logiciel du fabricant après une charge sur secteur, puis après un bref branchement USB au PC et de nouveau après débranchement. Une hausse immédiate qui persiste suggère un problème de mise à jour de la jauge. Pour partager un résultat, indiquer le modèle exact, sa version et ces observations. Garder les sauvegardes EEPROM privées, car elles contiennent les données d’appairage.

## Documentation

| Élément | Emplacement |
|---|---|
| **Protocole AV6302, checksum `0x0D66` et correctif v2 (final)** | [Protocole-Flash-RX-et-Correctif.md](docs/Protocole-Flash-RX-et-Correctif.md) |
| **Outils de diagnostic, audit et flash ciblé** | [arctis7_rx_probe.py](tools/arctis7_rx_probe.py), [arctis7_rx_patch_audit.py](tools/arctis7_rx_patch_audit.py), [arctis7_rx_flash_block.py](tools/arctis7_rx_flash_block.py) |
| Synthèse initiale et analyse de GG / DLL | [GEMINI.md](GEMINI.md), [GG 12AE](docs/Analyse-GG-12AE.md), [HandleAvneraCmd](docs/HandleAvneraCmd-12AE.md) |
| Historique des prototypes (archivé) | [research](research/), dont [Audit V15](research/Audit-V15.py) et [Verification-V15](docs/Verification-V15.md) |
| Extension de diagnostic pour [Avnera Dongle Rescue](https://github.com/9acker/avnera-dongle-rescue) | [Patch de diagnostic](patches/Avnera-RX-layout.patch) |

## Avant d’utiliser les outils

Consulter les [précautions et étapes détaillées](docs/Protocole-Flash-RX-et-Correctif.md). Les outils v2 utilisent Python 3.10+ sous Windows et la bibliothèque standard. La commande suivante vérifie l’état initial. Les commandes `probe` et `dump` changent temporairement le mode USB du casque et peuvent interrompre le son.

```powershell
python tools/arctis7_rx_probe.py status
```

## Archives de recherche

Les prototypes V3 à V15 et la demande initiale de contre-expertise précèdent le correctif v2. Leur numérotation appartient à une piste abandonnée.

Les scripts de recherche historiques ont été conservés pour retracer les décisions. Certains dépendent de fichiers locaux absents. Aucun firmware, binaire constructeur, journal brut ni fichier de capture n’est distribué. Les chemins dans les rapports font référence à l’espace de travail d’origine.

- **Hors ligne** — `efinfo.py` lit un fichier local. `rxlayout.py` contrôle aussi la version de la DLL installée. `Controle-V15-USB.py` exige une image V15 locale non incluse et interroge les descripteurs USB.
- **Lecture HID** — `Capacites-HID-RX.py` consulte les capacités Windows. `rxinfo.py` demande les descripteurs standard. `Diagnostic-HID-RX.py` écoute par défaut et son option `--feature` effectue une lecture HID ponctuelle.
- **Essais radio** — `Test-charge-murale.py` interroge le récepteur. `Recepteur-Arctis.py` mesure uniquement par défaut. Son option `--test` peut redémarrer le récepteur, couper le son et le micro et demander les droits administrateur. L’essai avec GG actif a nécessité un rebranchement physique. Ces scripts et le diagnostic HID utilisent `hidapi` (version locale 0.16.0).
- **Patch** — Extension non officielle et cumulative qui ajoute `ef-info`, `rx-info`, `rx-check`, `rx-layout`. L’application du patch et les commandes isolées ont été contrôlées sur une copie de la CLI. Aucune installation de l’outil complet ni fonction de flash RX.

Le dépôt n’est affilié ni à SteelSeries ni aux auteurs d’Avnera Dongle Rescue.
