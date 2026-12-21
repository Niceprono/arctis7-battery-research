> Archive antérieure au [correctif v2 et aux essais sur matériel](../../../README.md).

# Demande de contre-expertise — SteelSeries Arctis 7 2019

Peux-tu examiner ce dossier, distinguer observations, déductions et hypothèses, puis proposer le test non destructif le plus discriminant pour identifier l’origine de la jauge bloquée ? Privilégier une solution sans flash. Aucun changement de mode, installation ou écriture sur un appareil n’est demandé.

## Problème

Après charge sur secteur avec le casque éteint, son voyant reste rouge malgré plusieurs heures d’autonomie. La valeur radio était de 18 %. Après un bref branchement au PC elle est passée à 79 %. On ignore si l’alimentation seule, la présence de données USB ou le moment du réveil est déterminant. La recharge suivante a ramené la jauge à 99 %, puis 97 %. Les essais ultérieurs ne reproduisaient donc plus la panne.

## Matériel et logiciel

- Casque RX 1038:12AE, révision 0119, profil GG arctis_7_2018_rx, version 1.19.0.0. Récepteur radio TX 1038:12AD. Ne pas confondre ce modèle avec les 7+, 7X ou Nova.
- Le récepteur donne l’état radio par 06 14 et la jauge par 06 18. Aucun recalcul direct confirmé. Réinitialiser le récepteur sous Windows a interrompu l’accès USB, sans coupure radio prouvée.
- La base GG associe 170D:0100 au TX et 170D:0101 au RX générique. Le casque a toujours été observé en 1038:12AE. Le nom USB « Bootloader » ne prouve pas la disponibilité d’un secours autonome.
- GG 111.0.0.0 et SSEdevice.dll 2.2.1.0 ont fait l’objet d’une analyse statique. La branche examinée recherche un périphérique Avnera dont le PID est fourni dynamiquement. Elle emploie des tampons de 263 octets sur la référence obtenue. La collection FF00 du casque observé déclare 64 octets Feature. L’identité transitoire exacte n’a jamais été relevée sur ce casque. Un accès de lecture HID ne prouve pas la possibilité d’écrire ou de restaurer.
- La V15 est une hypothèse expérimentale, jamais installée. Elle laisse deux chances supplémentaires si la mesure répète exactement l’ancienne valeur. Le modèle passe 18 → 18 → 79, mais échoue avec trois répétitions ou une première valeur différente comme 17. L’ordre réel des événements, les indicateurs du processeur, l’initialisation et la disponibilité du marqueur mémoire restent incertains. Les images propriétaires et les binaires ne sont pas fournis.

## Questions prioritaires

1. Quelles observations permettraient de distinguer jauge mémorisée, problème de détection de charge et mesure périmée au réveil ?
2. Quelles conclusions de l’analyse du transport HID sont trop fortes, en particulier sur le PID dynamique et les longueurs de rapports ?
3. Quelles hypothèses de la V15 risquent de masquer le problème ou de bloquer la jauge ? Éviter d’ajouter un compteur supplémentaire sans preuve matérielle.
4. Proposer une procédure de test sans écriture au prochain voyant rouge, avec résultats attendus et critères d’arrêt. Identifier les sources vérifiables et signaler les informations manquantes.

Documents clés du dépôt : docs/Essais.md, docs/Transport-64-263.md, docs/HandleAvneraCmd-12AE.md, docs/Verification-V15.md et research/Audit-V15.py.
