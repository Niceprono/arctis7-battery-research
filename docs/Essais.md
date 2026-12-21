# Essais sur le matériel

Les valeurs indiquées sont celles de la jauge. La tension de la cellule et la capacité réelle n’ont pas été mesurées.

| Essai | Observation | Interprétation |
|---|---|---|
| Charge murale, jauge rouge puis connexion USB au PC | 18 % puis 79 % | Symptôme réel. L’alimentation et la présence d’un hôte USB changent ensemble. |
| Redémarrage normal avec puis sans câble | Radio inactive puis active, 99 % | La jauge n’était plus bloquée lors de cet essai. |
| Redémarrage PnP avec Engine actif | Événement 225, code 3010, retour après rebranchement | Conflit avec SteelSeries Engine. |
| Redémarrage PnP avec GG fermé | Retour en environ 0,5 s, 97 % | Première réponse déjà connectée. |
| Désactivation Windows 5 s, deux essais | Absences USB de 5,63 et 5,59 s. LED blanche restée fixe au second essai. 97 % avant et après. | Aucune perte radio démontrée. Impossible d’évaluer une correction de jauge à ce niveau. |
| Casque branché en USB | 1038:12AE, révision 0119, nom SteelSeries Arctis 7 Bootloader | Le nom est également présent dans l’image officielle. |
| Lecture HID FF00 | 64 octets reçus, ID FF, données non nulles | Pas de signification établie du contenu. Aucune entrée spontanée pendant deux fenêtres de 5 s. |
| Lecture des capacités Windows | FF00:0001 entrée 64, sortie 0, Feature 64. FFC0:0001 entrée 20, sortie 20, Feature 0. | Aucun descripteur 170D:0101 observé. |
| Bascule `FF 02 00 0A` puis reset `FF 02 00 05` (`arctis7_rx_probe.py probe`) | `170D:0101` (`Avnera AV6302`), `FF00:0001`, `Input=257`, `Output=0`, `Feature=263`. `chip_id=0x0D`, `chip_rev=0x03`, `reg_base=0xB53A`, `buf_addr=0xBB5C`, `0xF0E1=0xA5`, `0xB53A=0x02`, retour propre en `1038:12AE`. | Protocole `SSEdevice.dll` confirmé sur matériel réel. Géométrie EEPROM I²C 64 Ko, pages 128 o. |
| Dump EEPROM 64 Ko en lecture seule (`arctis7_rx_probe.py dump`) | Canari `0x0000` OK (`6a 00 95 5a 0d bc 60 bb`), lecture rapide 64 o OK. `0` octet différent sur `0x0000..0x4D1C` vs `.ef` officiel. `macconfig` actif à `0x4D1D..0x4D36` (ID `0x06`, adresses MAC locales non publiées), EQ `0xF401..0xF8C8`, `UserData` `0xFC00..0xFC16`, jauge `74 8b` (`116`, `255-116`) à `0xFFFE..0xFFFF`. | Firmware exécuté identique au `.ef` 1.19.0.0. Sauvegarde locale complète conservée hors dépôt. |
| Flash bloc `0x2000..0x2FFF` **sans** compensation de checksum `0x0D66` | `4096/4096` octets vérifiés, en-tête et `macconfig` intacts. Après `FF 02 00 05`, `1038:12AE` ne revient pas ; `probe` lit `0xF0E1=0xA5` en `170D:0101`. | **Autonomie du bootloader ROM `170D:0101` prouvée.** `clientRun` exige le checksum 8 bits `0x0D66 = (sum(0x0D67..0x3FDF) + 1) & 0xFF = 0x8D`. |
| Restauration bloc stock `0x2000..0x2FFF` (`restore`) | `4096/4096` vérifiés, retour immédiat en `1038:12AE` (`Feature=64 o`). | Récupération logicielle sans outil matériel validée. |
| Flash patch **v1** avec compensation `0x0D66` (`R5 >= 101` ignoré) | `4096/4096` vérifiés, retour `1038:12AE`. Débranché : son et liaison radio OK, **LED éteinte**. | `0x23FA..0x24EC` ne borne pas `R5` à 100 (`R5=116` à 4,21 V débranché, jusqu'à `150` en charge). La v1 sautait la mise à jour LED `[0xEE49]` batterie pleine. |
| Flash patch **v2** (`0x24EC..0x2558`, `101..254 → 100`, `255` ignoré, saut `≥ +15` pts hors charge, checksum `0x8D`) | `4096/4096` vérifiés (`SHA-256 = ae59935345632172d2c6e0b55ea075fa68439d4b77a42ca5259d1e5b6419490a`), en-tête et `macconfig` intacts, retour `1038:12AE`. Débranché : **son, radio et LED verte clignotante OK**. | Correctif validé sur matériel réel. Voir [Protocole-Flash-RX-et-Correctif.md](Protocole-Flash-RX-et-Correctif.md). |

La procédure pratique à évaluer lors de la prochaine occurrence consiste à allumer le casque encore branché au chargeur mural, puis à le débrancher et vérifier si le changement persiste après rallumage. Cette méthode est [rapportée par un utilisateur](https://www.reddit.com/r/steelseries/comments/j2gcxm/) et reste à vérifier sur cet exemplaire.
