# Arctis 7 2019 (RX `1038:12AE`) — Protocole de flash USB/HID, checksum `clientRun` et correctif batterie v2

Ce document consigne les découvertes confirmées sur le matériel réel (casque Arctis 7 2019 `1038:12AE`, révision `0119`, firmware `1.19.0.0`), la résolution du protocole `SSEdevice.dll`, la validation de l'autonomie du bootloader ROM `170D:0101`, la formule du checksum 8 bits de `clientRun` (`0x0D66`) et le correctif chirurgical v2 (`0x24EC..0x2558`) installé et vérifié.

> **Aucun fichier binaire, firmware constructeur ni donnée d'appairage personnelle n'est distribué dans ce dépôt.** Les adresses MAC locales dans `macconfig` sont anonymisées (`xx xx xx xx`).

---

## 1. Protocole USB/HID Avnera AV6302 décodé depuis `SSEdevice.dll` 2.2.1.0

L'analyse statique de `SSEdevice.dll` (`SHA-256 6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5`, fonctions `0x3B30` et `0x20E0..0x3144`) a permis de décoder l'intégralité du transport utilisé pour les images `.ef` (EEPROM I²C).

### 1.1 Bascule logicielle et retour

Sur la collection HID `FF00:0001` :

| Phase | Cible | Rapport HID (`SET_FEATURE`, ID `0xFF`) | Effet confirmé |
|---|---|---|---|
| Entrée bootloader | `1038:12AE` (`Feature=64 o`) | `FF 02 00 0A` (zéro-paddé à 64 o) | Ré-énumère en `170D:0101` (`Avnera AV6302`) |
| Sortie / soft-reset | `170D:0101` (`Feature=263 o`) | `FF 02 00 05` (zéro-paddé à 263 o) | Redémarre vers `1038:12AE` si l'EEPROM est valide |

Descripteur réel observé sur `170D:0101` :

```text
170D:0101  FF00:0001  Input=257  Output=0  Feature=263  produit='Avnera AV6302'
```

### 1.2 Identification de la puce (`op 0x81`)

Toutes les commandes de registre/RAM passent par `SET_FEATURE` (263 o) et `GET_FEATURE` (263 o, ID `0xFF`) :

- **Lecture (`op 0x81`, 1 à 8 o)** : `FF 0A 00 FD 04 00 00 05 81 <addr_lo> <addr_hi> <len> 00 03`  
  Réponse attendue : `resp[8:11] == [0x81, addr_lo, addr_hi]`, données à `resp[11 : 11 + len]`.
- **Écriture RAM/registre (`op 0x00`, 1 à 8 o)** : `FF <5+len_inner> 00 FF 04 00 00 <4+len> 00 <addr_lo> <addr_hi> <data...>`

Table `(chip_id @ 0xF004, chip_rev @ 0xF002) → (reg_base, buf_addr)` extraite de `SSEdevice.dll` (`0x24E0..0x2588`) :

| `chip_id` | `chip_rev` | `reg_base` | `buf_addr` |
|---:|---:|---:|---:|
| `0x0C` | `0` ou `1` | `0xC41B` | `0xC756` |
| `0x0C` | `2` | `0xC44A` | `0xC764` |
| `0x0C` | `3` | `0xC42D` | `0xD312` |
| `0x0D` | `2` | `0xC451` | `0xC771` |
| **`0x0D`** | **`3`** | **`0xB53A`** | **`0xBB5C`** |

Sur cet Arctis 7 2019 : **`chip_id = 0x0D`**, **`chip_rev = 0x03`**, **`reg_base = 0xB53A`**, **`buf_addr = 0xBB5C`**.

### 1.3 Géométrie EEPROM I²C 64 Ko et configuration

Les deux premiers octets de `firmware-arctis-7-2018-rx-v1.19.0.ef` (`6A 00`) encodent la géométrie EEPROM :

- Taille totale : **65 536 o (64 Ko)**
- Taille de page : **128 o (`0x80`)**
- `addr_bytes` : `0` (adressage 16 bits type I²C 24C512)
- Mode moteur : `0xB53A = 0x02` (I²C — **aucun effacement de secteur** pour `.ef`)

Registres lus en direct sur `170D:0101` juste après la bascule :

```text
0xF0E1..0xF0E2 (pin mux) : a5 00
0xB53A (engine mode)     : 02
0xB543..+14 (cfg)        : 6a 00 5a 0d 00 00 01 00 00 80 00 00 00 00 00
```

Configuration appliquée avant lecture/écriture (identique au chemin `.ef` de `SSEdevice.dll`) :
`0xF0E1 = 0xA0`, `0xB53A = 0x02`, `0xB54E = 0x00000000`, `0xB547 = <IBH>(65536, 0, 128)`, `0xC0A7 = 0x00`.

### 1.4 Lecture EEPROM (`op 0x84`) et écriture ciblée par bloc de 4096 o (`0xE4` + `op 0x03`)

- **Lecture EEPROM → RAM** : écrire `reg_base+1` (`addr32` LE), `reg_base+5` (`ram16` LE), `reg_base+7` (`len16` LE), puis déclencher `op 0x84` (`FF 07 00 FF 04 00 00 02 84`) et lire le tampon RAM par tranches de 8 o via `op 0x81`. Transfert validé en **blocs de 64 o**.
- **Écriture d'un bloc de 4096 o (sans signature ni hash dans `SSEdevice.dll`)** :
  1. Envoyer 16 rapports `SET_FEATURE` de **263 o** avec Report ID **`0xE4`** (`7 + 256 = 263` o) :
     ```text
     E4 00 <idx 0..15> 00 00 00 01 <256 octets de données>
     ```
  2. Écrire `reg_base+1` (`addr32` LE, ex. `0x00002000`), `reg_base+5` (`buf_addr` LE, `0xBB5C`), `reg_base+7` (`0x1000` = 4096 o).
  3. Déclencher `op 0x03` : `FF 07 00 FF 04 00 00 02 03`.
  4. Attendre la fin d'écriture I²C (`1,5 s`), puis **relire les 4096 o** pour vérification intégrale avant `FF 02 00 05`.

---

## 2. Cartographie EEPROM 64 Ko, autonomie de `170D:0101` et checksum `clientRun`

### 2.1 Comparaison dump 64 Ko vs `.ef` officiel

| Plage EEPROM | Contenu | Écart vs `.ef` officiel `1.19.0.0` |
|---|---|---|
| `0x0000..0x4D1C` | `clientInit`, `clientRun`, tables, `USB_Enum_Data`, etc. | **0 octet différent** |
| `0x4D1D..0x4D36` | `macconfig` actif (appairage radio unique du casque) | `06 16 00 e3 06 d2 cb 01 0d 03 06 11 b1 xx xx xx xx 01 01 04 0c b1 xx xx xx xx` (placeholder `86 ... 00 00 00 00` dans `.ef`) |
| `0xF401..0xF8C8` | Coefficients EQ (`1224` o) | Hors `.ef` |
| `0xFC00..0xFC16` | `UserData` (`23` o de réglages casque) | Hors `.ef` |
| `0xFFFE..0xFFFF` | Jauge batterie persistante (valeur + complément) | `74 8b` (`0x74 = 116`, `0x74 + 0x8B = 0xFF`) |

### 2.2 Formule du checksum 8 bits des sections (`0x0D66`)

Sur **18/18 sections `clientInit` et `clientRun`** des fichiers `.ef` présents dans SteelSeries GG (`arctis7`, `arctis_7_2018`, `arctis_1w`, `arctis_1x`, `arctis_7p`, `arctis_7x`, `secondary_fw_avnera`), l'octet situé immédiatement après l'instruction initiale `BC 60 BB` (`section[+3]`) est le checksum 8 bits exact du reste de la section :

```text
section[+3] == (sum(section[+4 : fin]) + 1) & 0xFF
```

Pour `clientRun` de l'Arctis 7 2019 (`0x0D63..0x3FDF`) :

```text
patched[0x0D66] == (sum(patched[0x0D67 : 0x3FDF]) + 1) & 0xFF == 0x8D
```

### 2.3 Preuve matérielle de l'autonomie de `170D:0101`

Lors du premier essai de flash sans compensation de l'octet `0x0D66` :
1. L'écriture de `0x2000..0x2FFF` a réussi et a été relue `4096/4096` conforme.
2. Après le soft-reset `FF 02 00 05`, le casque n'est pas revenu en `1038:12AE`.
3. `status` / `probe` a montré **`0xF0E1 = 0xA5`** (reset bien effectué) et le casque **automatiquement retombé dans le bootloader ROM `170D:0101`**.
4. La restauration de `stock_block_2000.bin` via `170D:0101` (`4096/4096` vérifiés) a immédiatement ramené `1038:12AE`.

---

## 3. Cause racine et correctif chirurgical v2 (vs V15 historique)

Les anciens prototypes `V3`–`V15` (conservés dans `research/`) modifiaient jusqu'à 263 octets sur 7 zones dont du code extérieur au filtre batterie. La réanalyse directe de `0x23FA..0x2558` a permis un correctif beaucoup plus simple, **limité au seul bloc `0x2000..0x2FFF`** (zéro écriture sur `0x0000..0x1FFF` ni sur `0x3000..0xFFFF`).

### 3.1 Le bug stock (`0x24EC..0x24FA`)

```asm
0x24ec: MOV R0, [0xED6F]   ; premier calcul après boot ?
0x24ef: JZ  0x24fd         ; sinon -> filtre monotone normal
0x24f1: MOV R0, [0xEDEC]
0x24f4: INC R0
0x24f5: MOV R1, [0xEDED]   ; 0x00 si sauvegarde EEPROM valide
0x24f8: INC R1
0x24f9: OR  R0, R1         ; Z=1 UNIQUEMENT si ancienne == 0xFFFF
0x24fa: JMP 0x2511         ; ignore la mesure si ancienne jauge valide != 0xFFFF !
```

Même au tout premier calcul (`ED6F == 1`), si une sauvegarde valide (`18 %`) est restaurée d'EEPROM, le firmware stock ignore la nouvelle mesure, efface `ED6F = 0`, et le filtre monotone bloque ensuite toute remontée hors charge (`EED7 == 0`).

### 3.2 Le piège de `R5 > 100` (retour d'expérience v1 → v2)

Le calcul de pourcentage en `0x23FA..0x24EC` **ne borne pas `R5` à 100** :
- Débranché au-dessus de `3750 mV` : `R5 = 50 + (V − 3750) / 7` → à batterie pleine (~4,21 V), **`R5 = 116` (`0x74`)**, valeur réellement retrouvée dans le dump à `0xFFFE..0xFFFF` (`74 8b`).
- En charge au-dessus de `4180 mV` : `R5` monte jusqu'à **`150`**.

La **v1** du correctif rejetait toute entrée `R5 >= 101` en sautant la mise à jour LED `[0xEE49]` : le son et la radio fonctionnaient, mais la **LED ne clignotait plus** lorsque la batterie était pleine.

### 3.3 Conception et vérification du correctif v2 (`0x24EC..0x2558`, 109 o)

1. **Borne `R5`** : `R5 == 255` est ignoré sans modifier la mémoire ni `ED6F` ; **`101..254` est borné à `100`**.
2. **Premier calcul / sauvegarde invalide** : accepte immédiatement si `ED6F != 0`, `EDED != 0` ou `old >= 101`.
3. **Filtre anti-rebond + déblocage autonome** :
   - En charge (`EED7 != 0`) : accepte hausses/égalités, refuse baisses.
   - Hors charge (`EED7 == 0`) : accepte baisses, filtre les petits rebonds (`+1` à `+14` pts), **accepte tout saut `≥ +15` pts** (permet de prendre en compte une recharge effectuée casque éteint ou en veille).
4. **LED & sortie propre** : met à jour `[0xEE49]` (`1` vert `≥ 50`, `3` jaune `≥ 20`, `2` rouge `< 20`), efface `ED6F = 0`, compense la somme modulo 256 via `0x254A: MOV R1, #0x12` (**somme zone = `0xAE`**, **checksum `clientRun` = `0x8D`**), et sort avec `R0 = 0` à `0x2558` (`CLR R0`).
5. **Audit statique et émulation** :
   - Sous-ensemble d'opcodes déjà présents dans `clientRun` (`0x10`, `0x15`, `0x28`, `0x51`, `0x71`, `0x75`, `0x79`, `0x90`, `0x91`, `0x98`, `0x99`, `0xC8`, `0xE0`, `0xE1`, `0xE8`, `0xE9`), **sans `0x30`, sans pile, sans saut arrière**.
   - Chaque `JC`/`JNC` suit immédiatement un `CMP R0, R1` (drapeau `C` invalidé après toute autre instruction).
   - **`208 896 / 208 896` transitions** conformes à la spécification Python indépendante.
   - Scénarios batterie pleine (`old=116, R5=116 → 100`, `old=18, R5=116 → 100`, charge `R5=150 → 100`, sentinelle `255` puis `116 → 100`) tous validés avec `LED=1` (vert).

Empreintes SHA-256 des blocs `0x2000..0x2FFF` (non spécifiques à un casque individuel) :
- `stock_block_2000.bin` : `5d1758bb1a5f99d8adae5b79a0a074e9726c01e51bae4a6f8f74aec552727cb4`
- `patched_block_2000.bin` (v2) : `ae59935345632172d2c6e0b55ea075fa68439d4b77a42ca5259d1e5b6419490a`

**Résultat matériel final** : flash v2 (`4096/4096` octets vérifiés, `0x0000..0x0007` et `macconfig` intacts), soft-reset → `1038:12AE` revenu, **son, connexion radio et LED verte clignotante confirmés fonctionnels débranché**.

---

## 4. Reproduire la procédure (Windows, SteelSeries GG fermé)

> **Risque de panne définitive.** Uniquement pour le casque RX `1038:12AE` révision `0119`, firmware `1.19.0.0`. Ne jamais utiliser sur le récepteur TX ou sur un autre modèle. La récupération observée sur cet exemplaire ne couvre pas tous les échecs possibles. Conserver une copie privée de la sauvegarde d’origine avant toute écriture. Ne pas lancer Python en mode optimisé (`-O`, `-OO` ou `PYTHONOPTIMIZE`), car certains contrôles reposent sur `assert`.

Lancer depuis la racine du dépôt (Python 3.10+, bibliothèque standard + `ctypes` uniquement, aucune dépendance externe) :

```powershell
# 1. Vérifier que SteelSeries GG est fermé et que 1038:12AE est détecté
python tools/arctis7_rx_probe.py status

# 2. Sans écriture EEPROM, interruption USB temporaire : aller-retour 1038:12AE -> 170D:0101 -> 1038:12AE
python tools/arctis7_rx_probe.py probe --trace

# 3. Sans écriture EEPROM, changement de mode USB : sauvegarde complète 64 Ko (conserver précieusement)
python tools/arctis7_rx_probe.py dump --out arctis7_rx_eeprom_64k.bin

# 4. Hors ligne : assembler et auditer le patch v2, exporter les blocs 4 Ko
python tools/arctis7_rx_patch_audit.py --dump arctis7_rx_eeprom_64k.bin --out-dir .
```

### Écriture facultative du correctif

Comparer les empreintes des deux blocs avec celles de la section 3.3. En cas d’écart, arrêter ici. La commande demande une confirmation interactive. Ne pas débrancher le casque pendant l’écriture et la vérification.

```powershell
python tools/arctis7_rx_flash_block.py flash
```

### Restauration uniquement pour annuler le correctif

Cette opération réécrit le bloc d’origine du même casque. Elle suppose que le casque reste accessible et que la sauvegarde initiale est intacte.

```powershell
python tools/arctis7_rx_flash_block.py restore
```

> Les fichiers `.bin` sont ignorés par `.gitignore`. Ne jamais partager `arctis7_rx_eeprom_64k.bin` publiquement : il contient `macconfig` (données d'appairage uniques du casque).
