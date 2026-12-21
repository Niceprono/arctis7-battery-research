# Arctis 7 2019 — V15 expérimentale

**Ne pas flasher.** Le format du fichier a été vérifié. Son acceptation par GG, son exécution sur le casque et la récupération après un échec restent inconnues. Aucun fichier de GG remplacé ni appareil modifié.

## Fichier contrôlé

- La base officielle est firmware-arctis-7-2018-rx-v1.19.0.ef, produit 272110254, arctis_7_2018_rx, casque USB 1038:12AE. Le récepteur 1038:12AD ne doit pas recevoir cette image.
- Le fichier de sortie correspond aux octets assemblés par Audit-V15.py, sans exécution de la simulation. Le texte occupe 258 371 octets pour 19 767 octets décodés. Les adresses sont continues, de 0x0000 à 0x4D36.
- Les 23 sections gardent leurs limites. Les 263 octets différents se trouvent dans clientRun. Les 22 en-têtes suivant clientInit conservent leurs longueurs et leur somme modulo 256 égale à 255. Ce contrôle couvre les en-têtes uniquement.
- clientInit, batparams, USB_Enum_Data et la version déclarée 1.19 restent identiques. Le nom de fichier V15 désigne le prototype. La version embarquée ne distingue pas cette copie de l’original.

| Plage examinée, bornes incluses | Octets différents |
|---|---:|
| 0x12F7–0x1308 | 17 |
| 0x136C–0x1386 | 27 |
| 0x13AF–0x13B1 | 3 |
| 0x24EC–0x2558 | 96 |
| 0x2937–0x298C | 82 |
| 0x3390–0x33BB | 37 |
| 0x3F76 | 1 |

Empreinte SHA-256 du fichier officiel  
`9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e`

Empreinte SHA-256 du fichier expérimental  
`3373565553630addfe7975034686c880c87bee0dea560990a6d02ddd5662ed0f`

## Installation et limites

La [procédure SteelSeries](https://support.steelseries.com/hc/en-us/articles/26712865249677-How-do-I-update-the-firmware-software-on-my-supported-SteelSeries-headset) repose sur une mise à jour proposée dans GG sous Windows, avec le casque et le récepteur connectés. [L’absence de bannière](https://support.steelseries.com/hc/en-us/articles/360056638111-How-do-I-check-if-my-device-s-firmware-is-up-to-date) signifie que GG considère le périphérique à jour. Aucune option vérifiée ne permet de choisir cette V15. La boîte de récupération Avnera sélectionne un modèle et ne fournit pas de sélecteur de fichier observé.

L’interprétation de la rotation 0x30 et des drapeaux, le déplacement du code de réveil et la libération du verrou après un démarrage interrompu restent à confirmer sur le matériel. La règle de la jauge tolère deux répétitions exactes de l’ancienne valeur. Rien ne prouve encore que le casque réel produise cette séquence. Le démarrage de secours autonome en 170D:0101 reste non confirmé. Une panne peut laisser le casque inutilisable.
