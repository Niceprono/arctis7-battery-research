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

La procédure pratique à évaluer lors de la prochaine occurrence consiste à allumer le casque encore branché au chargeur mural, puis à le débrancher et vérifier si le changement persiste après rallumage. Cette méthode est [rapportée par un utilisateur](https://www.reddit.com/r/steelseries/comments/j2gcxm/) et reste à vérifier sur cet exemplaire.
