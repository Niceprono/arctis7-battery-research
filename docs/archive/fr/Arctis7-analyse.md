# V15 — deux répétitions et arrêt pendant la restauration

Audit-V15.py travaille sur des copies en mémoire de l’image officielle. Aucun accès au casque, aucune image installable. Le résultat dépend de l’interprétation expérimentale du processeur.

## Ce qui change

La première et la deuxième estimation valides identiques à la jauge restaurée font avancer ED6F de 1 à 3 puis à 5. Une estimation différente, ou la troisième valide, consomme la demande et remet ED6F à zéro. Les entrées supérieures à 100 sont ignorées. En décharge avec 18 en mémoire, [18, 18, 79, 95] aboutit à 79 avec un seul recalcul. [18, 18, 18, 79] reste à 18 et [17, 79] reste à 17. Le compteur ne permet pas de dater une estimation.

L’arrêt conserve le verrou 128 tant que la restauration est en cours. En fonctionnement normal, il inscrit 8 pour la veille. La reprise réarme la demande uniquement si le bit 3 est présent. Le scénario testé suppose que l’initialisation finit par reprendre et libérer le verrou. Une coupure qui empêche définitivement cette étape n’est pas couverte.

## Vérifications

- 313 344 transitions comparées à une référence Python indépendante et 81 608 séquences avec zéro à trois répétitions.
- 338 arrêts simulés en injectant le prologue d’arrêt sur 169 positions sous verrou réparties sur quatre cas de sauvegarde, avec reprise avant ou après libération. Une mesure de 17 introduite sous verrou ne modifie pas la jauge. Les routines externes, une vraie coupure et des interruptions imbriquées ne sont pas émulées.
- 24 contrôles d’arrêt et de reprise, 131 072 restaurations et 1 183 injections précoces. Les 2 000 contrôles du contexte d’interruption restent limités aux registres, à la pile et aux onze octets du modèle.
- Le filtre tient dans 109 octets en déplaçant la reprise vers 0x1379 dans un autre bloc réécrit de 0x136C à 0x1386. Les lectures F150 à F153 sont conservées. Le premier essai a révélé un écart sur R6. Après correction du saut vers 0x1389, les huit registres et la pile concordent à 0x138B pour 4 096 contextes. Les drapeaux matériels, les éventuelles entrées indirectes dans ce bloc et l’hypothèse de rotation 0x30 ne sont pas validés. La V15 modifie donc aussi du code extérieur au filtre.

## Recherche d’une récupération autonome

Les dix journaux GG consultés ne montrent aucune détection effective de 170D:0101 ou AV6302. Quatre erreurs de lecture de version pour 1038:12AE ne prouvent aucun passage en secours. Les [notes officielles d’Engine 3.12.4](https://techblog.steelseries.com/2018/06/07/new-in-3.12.4.html) concernent certains Arctis Pro Wireless. Elles ne documentent pas le démarrage autonome de cet Arctis 7. Aucune garantie de récupération après un flash raté.

---

# V14 — une seconde chance intégrée au modèle d’instructions

Audit-V14.py lit le fichier officiel de GG et assemble la variante dans une copie volatile. Aucune image exportée, aucun échange USB. Le programme interprète des fragments d’instructions sur PC. Le comportement du processeur réel reste à vérifier.

## Résultat

Pour une jauge restaurée à 18, la première mesure de 18 à 0x33BB ou après la fin de l’initialisation actualise le voyant et laisse passer la mesure suivante. Une mesure de 79 produit 79 et le code de voyant 1. Une hausse ultérieure à 95 en décharge reste filtrée. Le cas [18, 18, 79] reste à 18 et [17, 79] reste à 17. La règle reconnaît une répétition exacte, sans moyen de dater une estimation.

## Implantation expérimentale

La zone 0x24EC à 0x2558 fait 109 octets. Les chemins d’arrêt et de reprise sont réadressés. La V14 utilise ED6F pour mémoriser l’état entre appels. 128 bloque pendant la restauration, 1 attend la première valeur valide, 101 accorde la seconde chance, 0 applique le filtre ordinaire et 2 indique la veille. La valeur 101 est un marqueur interne, jamais une mesure de batterie. Le test de référence Python est séparé de la routine interprétée.

Le filtre suppose que 0x30 décale la retenue de comparaison vers le bit 0 et que EED7 vaut 0 ou 1, conformément aux deux écritures directes identifiées. La sémantique de la rotation, des drapeaux après écriture, des interruptions et les accès indirects de la ROM restent incertains. Si un arrêt survient avant la fin de l’initialisation, le modèle remplace le verrou 128 par 2. Une initialisation contournée peut laisser le verrou actif. Ces scénarios n’ont pas été observés sur le casque.

## Vérifications hors ligne

- 261 120 transitions comparées à la variante de référence, sur 102 valeurs initiales, cinq états, deux modes et 256 entrées.
- 40 804 séquences, 20 comparaisons arrêt et reprise et 101 cycles avec appels répétés du réveil.
- 131 072 restaurations, 1 183 injections avant libération et 2 000 sauvegardes et restaurations simulées du contexte des interruptions.

## Récupération autonome

Le [dossier FCC HS00013](https://fccid.io/ZHK-HS00013/Letter/FCC-C2PC-Request-Letter-3484179.pdf) documente une modification de modulation en 2017. Les [photos internes](https://fccid.io/ZHK-HS00013/Internal-Photos/Internal-Photos-3139599.pdf) sont antérieures. Ces pièces ne prouvent ni la révision exacte du 12AE ni son comportement au démarrage si le programme principal est endommagé. Le manifeste GG 272110254 identifie le RX 1.19.0.0 sans décrire ce scénario. La récupération autonome en 170D:0101 reste non confirmée.

---

# V13 — première estimation périmée

**Résultat hors ligne.** Audit-V13.py rejoue le défaut au même décalage 0x2977, sur une restauration de 18 et 237, avec une estimation de 18 pendant la restauration puis 79 après initialisation du voyant. V12 aboutit à 18, V13 à 79. Le code est interprété en mémoire sur le PC. Aucun firmware exporté, aucun accès USB par ce script.

## Changement et limites

La V13 maintient ED6F à 128 pendant la restauration et le passe à 1 à la fin de la routine 0x3390 appelée depuis 0x10BA. Elle regroupe certaines écritures pour conserver la taille du code. L’ordre change pour EE55 et EE52 notamment. La comparaison porte sur les valeurs finales et ne garantit pas l’innocuité de ce changement sur la puce. L’interprétation suppose le chargement initial du verrou. Si l’initialisation du voyant est contournée, la jauge peut rester bloquée. Le réveil avec mémoire conservée et les effets des interruptions réelles restent inconnus.

- 131 072 comparaisons des états de restauration et des données finales de l’initialisation du voyant. Les huit registres et la pile sont comparés au point de sortie de la restauration, avant l’initialisation du voyant.
- 2 000 restaurations simulées du contexte des interruptions. Les indicateurs matériels ne sont pas couverts.
- 1 183 injections de mesures avant libération du verrou, sur quatre états de sauvegarde, suivies d’une estimation de 79 acceptée. Les appels externes et le temps entre les deux routines ne sont pas émulés.

## Après libération du verrou

La V13 seule peut encore bloquer sur 18 suivi de 79 si les deux mesures arrivent après l’initialisation. Une variante Python séparée accorde un seul sursis à une première estimation identique à la valeur restaurée. Elle actualise le voyant et laisse la prochaine valeur valide bénéficier du recalcul. Les 40 804 séquences testées couvrent les valeurs de 0 à 100 en charge et décharge, avec une répétition et des données invalides ou avec deux répétitions. Après deux répétitions, la règle normale reprend. En décharge, [18, 79] donne 79, [18, 18, 79] reste à 18 et [17, 79] reste à 17. Cette variante utilise un état local Python et ne figure pas dans les instructions V13. Une estimation identique ne permet pas à elle seule de savoir si le capteur a fourni une valeur fraîche.

## Recherche de récupération

Les sept journaux SetupAPI et six journaux d’événements Windows examinés contiennent des traces du 1038:12AE, aucune pour 170D:0101 ou 170D:0100. Les traces conservées sont partielles. Un [témoignage Arctis 7](https://www.technopat.net/sosyal/konu/ss-arctis-7-avnera-av-6302-isimli-bir-cihaz-baglandi.1153775/) mentionne Avnera AV6302 après une panne, sans établir l’identifiant USB exact et l’indépendance de la ROM. Aucun essai de basculement ni flash.

---

# Arctis 7 2019 — bilan V12

**Décision conservatoire.** Aucune image à installer. Rien n’a été flashé. Le récepteur a indiqué 99 % sur trois lectures successives à 17 h 06. Le défaut initial ne peut donc pas être reproduit à ce stade.

## Résultats reproductibles avec Audit-V12.py

Le modèle suppose que le bit 7 de ED6F est positionné au chargement initial des données, puis effacé au cours de la restauration. La correspondance avec la donnée à 0x3F76, les instructions, le déclenchement des interruptions et les indicateurs du processeur ne sont pas confirmés sur la puce.

- 2 000 contextes simulés restaurent les huit registres, la pile et onze octets. Les 131 072 comparaisons au retour de lecture ou avant l’appel externe suivant concordent avec le modèle de référence.
- 208 896 contrôles du filtre passent. Une mesure de 79 injectée pendant la restauration donne 0 divergence sur 101 positions avec verrou contre 9 sans verrou. Le critère accepte une mesure ignorée ou un résultat équivalent au traitement après restauration. Les mesures ignorées ne sont pas mises en attente. La convergence suppose une nouvelle mesure.
- **Contre-exemple.** Au décalage 0x2977, juste après libération du verrou, une estimation de 18 puis une de 79 en décharge laissent la jauge à 18. Les séquences 79 puis 79 et 255 puis 79 donnent 79. Si le verrou est initialisé sans restauration ultérieure, dix mesures de 79 sur dix sont ignorées. Un réveil qui conserve la mémoire peut aussi ne pas initialiser ce verrou. Il manque une observation de la première estimation réellement fiable.

## Récupération

Dans app.asar de GG, le dialogue Avnera associe 386728193 (170D:0101) au casque RX et peut présélectionner le modèle à partir du transmetteur. La traduction anglaise contient « Recover Headset ». Cette procédure suppose que le périphérique apparaisse déjà. Aucun élément observé ne garantit cette apparition si le programme principal du 1038:12AE est endommagé.

## Essai sans flash

Si le voyant reste rouge après une charge prolongée, lancer Test-charge-murale.py avec Python 3.14 sur ce PC, en conservant le dossier work. Garder le récepteur au PC et utiliser uniquement le chargeur mural pour le casque pendant tout le test. Le script contrôle la présence USB aux points de mesure et lors des vérifications radio, sans surveillance continue pendant les saisies. Il mesure le niveau annoncé et demande la couleur après rallumage. Les seuils de deux points et 50 % sont des critères de tri pour cet essai. Le test ne mesure pas la capacité réelle. Six scénarios simulés ont vérifié les conclusions du script. Le cas réel à jauge basse reste à tester.

---

# Arctis 7 2019 — audit V11

La V11 conserve les registres généraux aux deux points de comparaison du modèle. Elle sauvegarde temporairement le résultat de lecture sur la pile, vérifie le complément avant de traiter la jauge et réactive la première mesure après cette vérification. Audit-V11.py travaille sur une copie en mémoire.

- 131 072 comparaisons de la pile, de la destination et des huit registres avec l’original, pour les 65 536 paires possibles et les statuts 0 et 1. Les résultats concordent au retour sur erreur ou avant le second appel externe en cas de succès.
- 1 020 vérifications complémentaires pour les statuts non nuls sur quatre paires de données. Les registres concordent dans le modèle.
- L’analyse des routines présumées d’interruption a été reproduite sur 2 000 contextes.

## Mesure intercalée pendant la lecture

Dans le test qui introduit artificiellement une mesure complète entre deux instructions, la V11 produit zéro état divergent sur 30 positions après succès, contre 7 sur 29 en V10. En cas d’erreur, 3 positions sur 15 aboutissent encore à un état divergent, contre 5 sur 14 en V10. Une interruption réelle de ce type n’a pas été observée.

La comparaison ne couvre pas les indicateurs matériels. La V11 ajoute un octet temporaire de pile et décale le premier appel d’un octet. L’espace disponible sur la pile, les interactions avec la ROM et l’exécution sur le matériel restent inconnus. Aucune image installable produite.

SteelSeries mentionne [une correction du voyant de batterie en 2017](https://techblog.steelseries.com/2017/09/05/new-in-3.11.2.html). Cette publication précède l’image 1.19 examinée et ne démontre pas l’existence d’un correctif plus récent pour le modèle 12AE.

---

# V10 — audit des registres et des interruptions

**Conclusion : la V10 n’est pas validée sur la puce.** Le script Audit-V10.py lit uniquement le fichier officiel local de GG. Aucun accès USB. Les positions citées sont des décalages dans l’image. Les interprétations d’instructions s’appuient sur une architecture apparentée.

## Écarts entre le code d’origine et la V10

Le contrôle distingue le registre R6 courant de celui sauvegardé sur la pile. Il varie séparément les 256 valeurs de R1 et de R6 pour chaque statut de lecture.

- Au retour d’erreur, les deux programmes renvoient 3 et rétablissent R6. Le programme d’origine place 0 dans R1. La V10 y laisse la valeur d’entrée.
- Lors d’une lecture réussie, juste avant l’appel externe à la position 0x299C, la V10 a remplacé R6 par le statut de lecture. L’original conserve le R6 courant. Avec une paire invalide (255, 255), R1 vaut également 101 dans la V10 contre 255 dans le code d’origine.
- Le comportement de la routine externe reste inconnu. Les tests précédents comparaient la mémoire à ce point et ne couvraient pas ces écarts. Les effets fonctionnels ne sont pas établis.

## Interruptions

Les initialisations à 0x10CA et 0x1138 semblent enregistrer les entrées 0x1FD1 et 0x2013. Leurs prologues sont identiques. La sortie commune à 0x204A se termine par un retour apparent d’interruption à 0x207E. Dans 2 000 essais, les instructions simulées ont restauré R0 à R7, les onze octets 0xB0E6 à 0xB0F0 et la pile initiale après modification aléatoire de ces données. Le corps des routines, les drapeaux et le mécanisme matériel de retour ne sont pas validés.

Deux tests de sensibilité distincts précisent les risques.

- Une mesure complète de 79 a été intercalée à chaque frontière d’instruction testée pendant la restauration. Sur erreur, 5 positions sur 14 ont produit un état différent des deux ordres séquentiels. Sur succès, 7 sur 29. Dans un cas, le marqueur était consommé alors que la jauge restait invalide. Aucun appel concurrent de ce type n’a été prouvé. Les mesures ordinaires pourraient passer par une file d’événements.
- L’inversion artificielle du drapeau utilisé par une branche a modifié le résultat ou quitté le modèle dans 12 cas sur 13. À 0x2516, le chemin rejoint le fragment de gestion d’arrêt puis un appel non simulé à 0x13B6. Ce scénario ne prédit ni la fréquence ni l’existence d’un défaut matériel.

## Récupération

La séparation ROM et mémoire externe sur le schéma Avnera ne prouve pas l’existence d’un programme USB de secours indépendant. Aucune preuve vérifiable de passage automatique de 1038:12AE à 170D:0101 après panne suivie d’une restauration de cette révision n’a été identifiée. La [procédure officielle](https://support.steelseries.com/hc/en-us/articles/115000030751-The-firmware-update-fails-or-freezes-and-I-am-unable-to-complete-it-What-do-I-do-now) suppose que GG puisse retenter la mise à jour.

---

# Arctis 7 2019 — V10, échec de lecture de la sauvegarde

**Résultat obtenu uniquement dans le simulateur.** Pour reproduire les tests, exécuter Simulation-Arctis7-V10.py avec Python 3.10 ou plus récent sur le PC qui contient le fichier officiel GG vérifié par le script. Le script travaille sur une copie en mémoire, sans communication USB et sans exporter de firmware.

## Changement depuis la V9

Le simulateur injecte le statut de la première lecture de mémoire à son retour, en position 0x2958. Un statut nul modélise l’échec. La V10 réactive la demande de mesure avant de traiter le statut. Elle invalide la paire de données partielle et repasse par le retour d’erreur 3 du programme d’origine. Si l’initialisation se poursuit, la première estimation entre 0 et 100 remplace la valeur inconnue. Le seuil du voyant est recalculé. La simulation inclut désormais la remise à zéro du code du voyant à l’initialisation.

| Test hors ligne | Résultat |
|---|---|
| RAM partielle (18, 0), indicateur à 0, erreur, puis 79 et 85 hors charge | Inconnu puis 79 puis 79 |
| 65 536 paires possibles après échec | Données invalidées, indicateur actif, retour 3 et registre empilé restauré |
| 65 536 paires après succès | Même état mémoire que dans la V9 avant le deuxième appel externe |
| 3 720 lectures hors plage puis 2 424 reprises | Attente conservée puis première mesure valide acceptée |
| Régression | 155 136 contrôles de jauge et 40 804 séquences de cycle réussis |

La V10 utilise R6 temporairement sur le chemin de lecture. La comparaison après succès porte sur la mémoire, sans garantir l’équivalence des registres à l’entrée de l’appel externe suivant. L’ordre des écritures peut aussi compter si une interruption intervient. Le modèle ne valide ni les accès physiques, ni la poursuite de l’initialisation après erreur, ni la façon dont GG afficherait la valeur interne 255 avant une mesure valide. « Inconnu » est la représentation Python. Aucune installation recommandée.

## Vérification indépendante de la récupération

Le [registre public USB](https://github.com/usbids/usbids/blob/master/usb.ids) attribue le fournisseur 170D à Avnera. La version consultée ne liste aucun produit sous ce fournisseur. Cette absence ne démontre pas que 0101 est inexistant. La base locale de GG référence 170D:0101 mais aucune preuve publique vérifiable ne relie, sur une même unité, un échec de démarrage de 1038:12AE à son passage autonome en 170D:0101 puis à une restauration réussie. Aucun basculement tenté.

---

# V9 — faisabilité des essais sur puce et contrôle du démarrage

**Pas de validation sur processeur réel.** Aucun moyen documenté de faire exécuter temporairement la V9 sur le casque commercial sans mise à jour n’a été identifié. La [fiche du composant envisagé](https://manuals.plus/m/20dcb37e40c312ec80d1dd38f50dd1e34f68d49405d194582865858ed02b6b8b.pdf#page=7) indique la présence de mémoire, sans fournir une interface d’essai. L’identification du composant dans cet exemplaire reste incertaine. Le [processus officiel](https://support.steelseries.com/hc/en-us/articles/26712865249677-How-do-I-update-the-firmware-software-on-my-supported-SteelSeries-headset) décrit les mises à jour distribuées par GG.

La voie de validation sans écriture serait un essai constructeur sur banc avec la même révision de processeur et un chargement temporaire pris en charge, si ce service existe. Les observations USB du casque en état d’origine ne peuvent valider le code modifié.

## Essais complémentaires hors ligne

Controle-demarrage-V9.py examine deux chemins. Il injecte le résultat présumé de lecture de la mémoire persistante. Un échec rejoint 0x29DE en contournant 0x2960. Le code d’initialisation du voyant à 0x3390 place le code interne à zéro. Ce zéro n’établit pas un niveau de batterie.

- 2 480 lectures invalides laissent le code du voyant à zéro et la première mesure en attente.
- Les 1 616 reprises testées acceptent la première mesure valide lorsque l’indicateur est actif. Il s’agit de quatre paires initiales, deux résultats de lecture, deux modes d’alimentation et 101 niveaux.
- Une lecture qui échoue avec la RAM à (18, 0) peut laisser apparaître 18 dans le modèle. Si l’indicateur est aussi effacé, 79 hors charge ne remplace pas 18. Cette combinaison est un cas simulé, sans preuve qu’elle survienne sur cet appareil.

## Récupération indépendante

Aucune preuve vérifiable retrouvée d’un aller-retour 1038:12AE → 170D:0101 → 1038:12AE avec le logiciel officiel après défaillance du démarrage. Le profil GG est une preuve de prise en charge logicielle, pas de l’autonomie de la ROM. Les contrôles complémentaires n’ont envoyé aucune commande au casque. La demande constructeur préparée séparément n’a pas été envoyée.

---

# Arctis 7 2019 — V9, résultats hors ligne

Les deux échecs des contre-tests V8 sont corrigés dans le simulateur. Le script Simulation-Arctis7-V9.py utilise le fichier officiel local et ne communique pas avec le casque. Aucune image installable n’est produite.

| Contre-test | V8 | V9 |
|---|---:|---:|
| Retenue conservée lors de la lecture mémoire | 0 écart sur 20 402 | 0 écart sur 20 402 |
| Retenue effacée | 10 100 écarts sur 20 402 | 0 écart sur 20 402 |
| Retenue positionnée | 10 100 écarts sur 20 402 | 0 écart sur 20 402 |
| Sauvegarde incohérente et charge pendant la veille | 101 mesures valides ignorées sur 101 | 0 mesure valide ignorée sur 101 |

La V9 consulte le résultat de la comparaison immédiatement, avant de charger le mode d’alimentation. Elle remplace une ancienne valeur hors plage dès la première estimation valide, même pendant la veille. Elle préserve le marqueur de veille pour le réveil suivant. Les 2 424 scénarios combinent quatre sauvegardes invalides, deux modes d’alimentation, trois hypothèses sur la retenue et 101 estimations. Les 40 804 séquences normales de la V7 restent concordantes.

**Limite importante.** Si aucune mesure valide n’arrive, le modèle conserve encore la valeur brute 255 et représente ce cas par « inconnu » dans Python. Le comportement réel du rapport USB et de la sauvegarde persistante reste à vérifier. Les tests ne valident ni la puce, ni les interruptions, ni une restauration du matériel.

**Récupération.** La recherche de notes de version anciennes et d’un utilitaire de réparation distinct n’a pas établi de méthode sans écriture pour passer de 1038:12AE à 170D:0101. Le [guide de réinitialisation](https://support.steelseries.com/hc/en-us/articles/4715903663373-Arctis-7-Won-t-Turn-On-Charge) ne certifie pas cette fonction. Aucun essai sur l’appareil. La confirmation manquante est une procédure d’entrée et de sortie sans écriture, propre à cette révision, avec le firmware principal indisponible.

---

# V8 — limites de la validation sans flash

**Décision : conserver le logiciel d’origine.** La V8 n’a pas été exécutée sur la puce. Aucun accès au casque pendant cette vérification. Le script Contre-tests-V8.py reproduit deux limites hors ligne à partir du fichier de distribution local.

## Essai sur processeur

La [fiche technique AV6302](https://manuals.plus/m/20dcb37e40c312ec80d1dd38f50dd1e34f68d49405d194582865858ed02b6b8b.pdf#page=7) distingue RAM et ROM. Elle ne documente pas de chargement temporaire pour ce casque commercial. Le composant exact reste à confirmer. La [procédure SteelSeries](https://support.steelseries.com/hc/en-us/articles/26712865249677-How-do-I-update-the-firmware-software-on-my-supported-SteelSeries-headset) couvre les mises à jour officielles. Les lectures USB de la jauge ne permettent pas de valider des instructions absentes du programme installé.

## Contre-tests

1. La comparaison suivie d’une lecture de la mémoire entre 0x2501 et 0x2505 dépend de la conservation du drapeau de retenue. Sur 20 402 comparaisons ordinaires, le modèle donne zéro écart quand le drapeau est conservé. Les scénarios artificiels où il est forcé à zéro ou à un donnent chacun 10 100 écarts. Il s’agit d’un test de sensibilité, pas d’un taux d’échec matériel. Le code du récepteur à 0x09B4 emploie une séquence apparentée mais différente. Il ne prouve pas le comportement de la puce du casque.
2. Avec la paire incohérente (18, 18), un arrêt simulé suivi d’un passage en charge laisse la valeur brute à 255 pour chacune des 101 estimations possibles. Le filtre Python affiche « inconnu ». La même estimation est ensuite acceptée dès la reprise. Le modèle n’établit pas ce que Windows afficherait réellement.

## Récupération

Aucune entrée ROM documentée trouvée pour 1038:12AE. Une confirmation constructeur devrait préciser si une exécution de diagnostic en RAM est disponible pour cette révision, et si la récupération en 170D:0101 fonctionne indépendamment du code principal après une mise à jour interrompue ou un démarrage défaillant. Aucun message envoyé au support.

---

# Arctis 7 2019 — V8, gestion des cycles dans la copie du firmware

**Résultat hors ligne.** Le script Simulation-Arctis7-V8.py lit le fichier officiel de GG, contrôle son empreinte et travaille sur une copie en mémoire. Il ne produit aucune image installable et ne communique pas avec le casque. Le programme du casque reste celui d’origine.

## Fonctionnement

La V7 suivait l’arrêt dans une variable Python. La V8 expérimentale fait exécuter les transitions par les instructions modifiées de la copie. La variable Python de la V7 sert de référence pour les comparaisons. L’octet de travail présumé 0xED6F représente trois états.

| Valeur | Rôle dans la simulation |
|---|---|
| 0 | Traitement ordinaire de la jauge |
| 1 | Acceptation de la première estimation valide attendue |
| 2 | Arrêt repéré. Les mesures suivent la règle ordinaire en attendant la reprise |

Une remise à zéro à l’initialisation ne suffit pas à réarmer la correction. Le chemin d’arrêt doit être exécuté avant que la remise en marche puisse faire repasser le marqueur de 2 à 1. La variante réutilise de la place obtenue en raccourcissant les comparaisons de niveau et de seuils. Elle conserve la taille de l’image brute. L’acceptation de l’image par un chargeur de firmware n’a pas été testée.

## Résultats et limites

- 256 valeurs d’entrée comparées sur les débuts de routines d’arrêt et de réveil.
- 155 136 contrôles de la jauge, couvrant les trois états, les deux modes, 101 niveaux précédents et 256 estimations injectées.
- 40 804 séquences concordantes avec la référence V7. Avec 18 en mémoire et 79 puis 85 hors charge, la jauge reste à 79 après le second signal d’allumage. Après arrêt et reprise, une mesure invalide suivie de 91 conduit à 91.

Les deux modèles partagent un interpréteur partiel. La concordance ne vérifie pas que le processeur réel conserve la retenue lors d’un chargement, que toute la mémoire concernée est disponible ou que les interruptions et appels indirects sont sans effet. Les comparaisons raccourcies supposent des pourcentages valides sur un octet. Les sorties USB et l’écriture persistante restent modélisées en Python. Une corruption de sauvegarde simultanée à une mesure en veille n’a pas fait l’objet d’une comparaison exhaustive. Le passage par les routines sélectionnées est simulé. L’absence totale de signal de reprise reste une limite.

## Récupération par la ROM

Aucune entrée officielle vérifiée sans écriture vers 170D:0101 sur 1038:12AE. Le [manuel SteelSeries](https://downloads.steelseriescdn.com/guides/Arctis7_Refresh_PIG_04.pdf) et les [photos du dossier FCC](https://fccid.io/ZHK-HS00013/Internal-Photos/Internal-Photos-3139599.pdf) ne suffisent pas à confirmer le composant monté sur cet exemplaire. Le schéma de référence [Avnera AV6302, pages 7 et 8](https://manuals.plus/m/20dcb37e40c312ec80d1dd38f50dd1e34f68d49405d194582865858ed02b6b8b.pdf#page=7) montre une ROM, sans préciser la présence d’un chargeur USB autonome. La [procédure officielle de dépannage](https://support.steelseries.com/hc/en-us/articles/115000030751-The-firmware-update-fails-or-freezes-and-I-am-unable-to-complete-it-What-do-I-do-now) ne résout pas cette incertitude. Le prototype reste réservé aux essais hors ligne.

---

# Arctis 7 2019 — V7, une seule correction par démarrage simulé

**Le double recalcul de la V6 est reproduit et corrigé dans le modèle Python. Aucun firmware installable, aucun accès au casque pendant cette étape.**

Hors charge, avec 18 en mémoire puis une estimation à 79, le deuxième signal de démarrage autorisait à tort la V6 à accepter 85. La V7 conserve 79. Elle continue à traiter les mesures courantes. Seule la dérogation permettant une remontée hors charge est limitée à une fois par cycle.

Le script Simulation-Arctis7-V7.py modélise un arrêt quand la routine à 0x13A8 passe réellement par l’écriture à 0x13AF. Le retour anticipé et la remise à zéro de 0x11C0 pendant l’initialisation ne comptent pas. La transition suivante par 0x1303 réactive alors la correction. Ce suivi utilise une variable Python. Aucune zone mémoire libre du casque n’a été validée pour cette variable. Les événements sont injectés et leur signification matérielle reste à confirmer.

| Contrôle | Résultat simulé |
|---|---|
| 40 804 séquences couvrant les deux ordres d’allumage, les deux sens de variation et les paires de mesures entre 0 et 100 | Une correction initiale et une nouvelle correction après un arrêt suivi d’une reprise |
| 101 cycles successifs | Une correction par reprise |
| Arrêt, réveil, estimation invalide puis 91 | La correction attend 91 |
| Aucun arrêt ni réveil observable, estimation passant de 18 à 79 hors charge | La valeur reste à 18, limite connue |

## Récupération autonome

Les pages 7 et 8 de la [fiche préliminaire AV6302](https://manuals.plus/m/20dcb37e40c312ec80d1dd38f50dd1e34f68d49405d194582865858ed02b6b8b.pdf#page=7) distinguent une ROM interne et une EEPROM externe dans le montage de référence. Elles ne précisent ni le contenu de la ROM ni les conditions d’entrée en récupération. La référence exacte de la puce du casque et son câblage n’ont pas été vérifiés physiquement. GG ne démontre pas que la puce peut prendre la main après un échec de démarrage. Il faudrait une confirmation pour la révision 1038:12AE couvrant deux cas distincts, écriture interrompue et image acceptée qui plante au démarrage.

---

# Arctis 7 2019 — observations réelles de remise en marche

**La liaison radio revient dans les deux essais. Le passage à la position 0x12F7 du fichier n’est pas démontré.** Cette position est une hypothèse issue de l’analyse de l’image officielle. Elle ne correspond pas directement à l’adresse du processeur.

| Heure locale | USB du casque | Réponse radio | Jauge rapportée |
|---|---|---|---|
| 16:37:18 | 1038:12AE | 01, inactive | Indisponible |
| 16:37:43 | 1038:12AE | 03, active | 99 % |
| 16:38:05 | Débranché | 03, active | 99 % |
| 16:38:09 | Débranché | 01, inactive | Indisponible |
| 16:38:19 | Débranché | 03, active | 99 % |

Les heures correspondent à la première observation de chaque état, avec un échantillonnage proche d’une seconde. Le récepteur a reçu uniquement des demandes connues d’état de connexion et de batterie. La dernière arrivée USB indiquée par Windows pour le casque date de 16:04:23 et son retrait de 16:38:05. Il n’y a donc pas de nouvelle énumération enregistrée pendant le premier allumage. Cela ne distingue pas les fonctions internes du casque. Les essais n’ont pas reproduit une jauge périmée.

## Interprétation du code

Deux références directes pointent vers 0x12F7 dans l’image fournie par GG, aux positions 0x17E7 et 0x1AF6. La première branche est conditionnelle même après un appui prolongé. La routine peut également revenir immédiatement lorsque 0xEDE3 est déjà actif. La séquence d’initialisation a son propre accès à cet état vers 0x1092 et 0x11C0. Elle peut calculer une première estimation à 0x121C indépendamment de la transition. Compter ces deux chemins comme deux réveils distincts pourrait donc faire accepter deux estimations au cours du même démarrage.

## Recherche de secours

L’image RX distribuée inclut le descripteur USB 1038:12AE. La séquence littérale des identifiants 170D:0101 n’a pas été retrouvée dans cette image. Cela ne permet pas de conclure à l’absence ou à la présence d’un mode en ROM. Aucun passage en 170D:0101 n’a été observé pendant la connexion USB. Une fois débranché, le casque ne peut pas être identifié par Windows sur ce câble. La [reprise d’une mise à jour interrompue](https://support.steelseries.com/hc/en-us/articles/115000030751-The-firmware-update-fails-or-freezes-and-I-am-unable-to-complete-it-What-do-I-do-now) ne donne pas de procédure d’entrée forcée. Aucune écriture de firmware ni commande de récupération.

---

# Arctis 7 2019 — V6, réveil sans relecture de la sauvegarde

**Résultat de simulation seulement. Le casque est inchangé.** Simulation-Arctis7-V6.py utilise le fichier officiel présent sur le PC et ne crée aucune image à installer.

La routine située à 0x12F7 examine l’état interne 0xEDE3. Elle revient immédiatement si celui-ci est déjà actif. Un chemin associé à un appui prolongé semble la rejoindre à 0x17E7, de même qu’un événement interne à 0x1AF6. La routine opposée à 0x13A8 efface cet état. La correspondance entre cette transition et le réveil réel du casque reste une hypothèse.

La V6 réactive l’acceptation de la première mesure valide lors du passage de zéro à un dans cette routine. Elle ne déclenche pas une mesure à elle seule. Le test commence avec 18 en mémoire, sans restauration. Les mesures injectées hors charge sont 255, 79, 78 et 85.

| Cas | Jauge dans le modèle |
|---|---|
| V5, transition observée | 18, 18, 18, 18 |
| V6, transition observée | 18, 79, 78, 78 |
| V6, sans transition, estimation de 79 | 18 |

Les 512 comparaisons du début de la routine couvrent 256 états et les deux valeurs de l’indicateur. Le simulateur compare les registres modélisés, les données et la pile au retour anticipé ou avant le premier appel externe. Il ne compare pas tous les indicateurs du processeur ni les interruptions. Les 20 402 scénarios de reprise et 40 804 contrôles suivants ont réussi. La simulation ne prouve pas que chaque réveil suit ce chemin ni qu’une reconnexion radio ne peut jamais le déclencher. Les limites des sorties USB et de la sauvegarde simulées en V4 demeurent.

## Recherche de récupération par référence matérielle

Le [manuel 2019](https://www.manualslib.com/manual/1752703/Steelseries-Arctis-7-Black-2019-Edition.html?page=28) donne HS-00013 pour le casque et HS-00013TX pour le récepteur. Le [dossier FCC du casque](https://fccid.io/ZHK-HS00013) couvre aussi du matériel antérieur. Aucune procédure confirmée pour passer de 1038:12AE à 170D:0101 sans écriture n’a été identifiée. La présence d’une interface de restauration dans GG ne garantit pas son accessibilité après une panne.

Question précise pour le support SteelSeries, non envoyée : « Sur l’Arctis 7 2019 HS-00013, USB 1038:12AE, firmware 1.19, existe-t-il une procédure officielle sans écriture pour entrer puis sortir du mode Avnera 170D:0101 si le firmware principal ne démarre plus ? Cette procédure fonctionne-t-elle indépendamment de clientInit et clientRun ? »

---

# Arctis 7 2019 — V5, réactivation au démarrage

**Résultat obtenu uniquement en simulation. Aucun flash ni accès au casque.** Le script Simulation-Arctis7-V5.py lit la copie officielle de GG sur le PC, vérifie sa version par empreinte et modifie deux fragments en mémoire. Il ne produit pas de fichier installable.

La V5 réactive la première estimation lorsque la restauration de la jauge s’exécute, même si l’indicateur était à zéro. Elle maintient cet état pendant les lectures hors plage. Une fois la première mesure valide acceptée, les comparaisons suivantes reprennent leur fonctionnement habituel.

| Scénario hors charge | Résultat simulé |
|---|---|
| 18 en mémoire, indicateur à zéro avant restauration | Les estimations 255, 101, 79, 78, 85 donnent 18, 18, 79, 78, 78. |
| Sauvegarde incohérente ou 255 avec complément correct | Les deux premières lectures affichent « inconnu », puis 79, 78, 78. |
| Réveil sans restauration avec indicateur à zéro | Une estimation de 79 ne remplace pas 18. |

Les 65 536 paires sauvegardées ont été contrôlées. Le modèle passe les 63 240 lectures invalides, les 41 208 premières mesures valides et les 20 402 comparaisons ultérieures avec le traitement d’origine. Ces nombres décrivent des cas simulés. Le calcul de la tension, les interruptions et les échanges matériels ne sont pas reproduits.

La modification réordonne des écritures pendant l’initialisation. Le modèle vérifie que les octets de configuration ont la même valeur avant l’appel suivant. Un effet transitoire reste possible. L’affichage « inconnu » et le refus de sauvegarder cette valeur restent des fonctions Python. Un effacement de l’indicateur après la restauration ou un démarrage qui saute cette étape ne sont pas corrigés.

## Recherche d’une autre méthode de récupération

Aucun outil autonome de récupération du casque 1038:12AE n’a été identifié dans les installations locales. Les [notes officielles d’Engine 3.12.4](https://techblog.steelseries.com/2018/06/07/new-in-3.12.4.html) concernent certains Arctis Pro Wireless. Le [guide de réinitialisation de l’Arctis 7](https://support.steelseries.com/hc/en-us/articles/45651386680461-Reset-Guide-Arctis-7-7) ne confirme pas l’entrée en 170D:0101. Sans procédure vérifiée, le prototype reste réservé à la simulation.

---

# Arctis 7 2019 — validation V4 hors ligne

**Aucun flash. Le mode de secours ne peut pas être déclenché de façon vérifiée à ce stade.**

La V4 rejette une sauvegarde dont les deux octets ne sont pas complémentaires ou dont la valeur dépasse 100. Elle conserve l’état interne « inconnu » jusqu’à la prochaine mesure valide. Cette mesure remplace une sauvegarde rejetée même si l’indicateur de première lecture est déjà effacé. Les lectures hors plage sont ignorées également après le démarrage.

| Sauvegarde | Mesures injectées | Résultat du modèle |
|---|---|---|
| Incohérente (18, 18) | 255, 101, 79, 78 | Inconnu, inconnu, 79, 78 |
| Complément correct mais valeur hors plage (255, 0) | 255, 101, 79, 78 | Inconnu, inconnu, 79, 78 |
| Valide (18, 237), démarrage complet | 255, 101, 79, 78 | 18, 18, 79, 78 |
| Valide mais périmée, indicateur déjà effacé, hors charge | 79 | 18, cas non résolu |

Le script Simulation-Arctis7.py vérifie l’empreinte de l’image officielle locale, puis travaille en mémoire. Il contrôle les 65 536 paires possibles, 63 240 lectures hors plage et 41 208 mesures valides suivies d’une restauration simulée. Une corruption qui transforme une paire valide en une autre paire valide est indétectable par ce seul contrôle.

**Limites.** Le modèle interprète les fragments de code modifiés qui valident la sauvegarde et acceptent une mesure. Les fonctions Python display et save représentent le comportement souhaité. Elles ne modifient pas la réponse USB ni l’écriture persistante du casque. Le code d’origine pourrait encore renvoyer 255 ou réenregistrer cette valeur avant une première mesure valide. Les effets sur les alertes en cas de mesures invalides répétées ne sont pas établis. Cette simulation ne produit aucune image installable.

**Récupération.** Le dialogue de GG suppose que le système détecte déjà le casque. Aucune méthode documentée et vérifiée sur 1038:12AE n’a été trouvée pour le faire apparaître en 170D:0101 sans flash. La [réinitialisation matérielle](https://support.steelseries.com/hc/en-us/articles/4715903663373-Arctis-7-Won-t-Turn-On-Charge) est destinée aux problèmes d’alimentation. Les procédures concernant 170D:0100 visent le récepteur. Aucune combinaison de boutons ni commande USB n’a été testée.

---

## Historique des vérifications des prototypes précédents
# Décision après contre-vérification — ne pas flasher le prototype

Le casque et le récepteur n’ont subi aucune écriture. Les résultats ci-dessous précisent les limites des premières simulations.

- Windows a gardé deux entrées USB 1038:12AE, révision 0119, nommées « SteelSeries Arctis 7 Bootloader ». Le descripteur USB du fichier .ef contient lui aussi cet identifiant à 0x469D et ce nom. Cela confirme la présence de cette interface lors d’un branchement antérieur. Rien ne prouve qu’elle reste accessible si le logiciel du casque ne démarre plus. Seul le récepteur 1038:12AD était présent avant le branchement du casque pour le contrôle suivant.
- La copie brute du casque fait 19 767 octets. La longueur déclarée de clientRun concorde avec la position de la section suivante. Le saut ajouté rejoint bien 0x296C selon la traduction d’adresses retenue. Aucun de ces contrôles ne valide un paquet de mise à jour. L’original local est une image de distribution, pas une sauvegarde lue sur le casque.
- Le prototype remplace la vérification de cohérence de la valeur sauvegardée. Dans le modèle, la valeur provisoire lue avant le premier calcul est 255. Le moment où la liaison devient disponible reste inconnu.
- Les essais supplémentaires ont injecté 101 et 255 comme premières estimations. Le modèle les a conservées. Rien ne permet de dire si le matériel les produit. Si l’indicateur initial est effacé avant la première estimation, le modèle atteint à 0x24FD une instruction non implémentée. Les 20 402 cas ne couvrent donc pas un démarrage complet.
- Avant tout essai matériel, il faudrait vérifier le démarrage complet, les mesures transitoires et une restauration indépendante du programme modifié sur un exemplaire de test de même révision.

SteelSeries décrit [la mise à jour officielle](https://support.steelseries.com/hc/en-us/articles/26712865249677-How-do-I-update-the-firmware-software-on-my-supported-SteelSeries-headset) et [le dépannage d’une mise à jour interrompue](https://support.steelseries.com/hc/en-us/articles/115000030751-The-firmware-update-fails-or-freezes-and-I-am-unable-to-complete-it-What-do-I-do-now). Ces procédures ne garantissent pas une restauration après installation d’une image personnalisée.

---

# Arctis 7 2019 — analyse de la jauge de batterie

Les deux images fournies par SteelSeries GG portent la version 1.19 et la date du 30 mai 2018. Leur présence sur le PC ne garantit pas une correspondance octet par octet avec le programme installé dans chaque appareil.

## V3 — reprise après une mesure invalide

**Décision : conserver le firmware officiel.** La V3 est une modification expérimentale testée uniquement en mémoire sur le PC. Aucun fichier à installer n’a été généré. Le casque et le récepteur n’ont reçu aucune commande.

Le modèle conserve la jauge restaurée et attend une première estimation comprise entre 0 et 100. Une valeur hors plage laisse la première mesure en attente. Une valeur valide est acceptée, puis le traitement d’origine reprend. Dans le modèle, les estimations successives 255, 101, 79, 78 avec une jauge initiale de 18 donnent 18, 18, 79, 78. Cela ne filtre pas les mesures physiquement erronées mais comprises entre 0 et 100.

### Indicateur de démarrage

Avec la correspondance d’adresses déduite de clientRun, 0xED6F correspond à 0x3F76 dans l’image. Cet octet vaut 1. La zone de remise à zéro repérée commence à 0xEDD8 et la restauration de 23 octets à partir de 0xED54 finit à 0xED6A. Cela appuie l’hypothèse d’un indicateur actif lors du chargement complet. Rien ne garantit qu’un réveil sans rechargement réinitialise cet octet. Le forcer à chaque mesure ferait perdre la distinction entre démarrage et fonctionnement normal.

### Résultats du modèle partiel

| Contrôle | Résultat |
|---|---|
| 65 536 paires d’octets de sauvegarde | Le traitement initial du couple valeur et complément est inchangé. |
| 31 310 lectures hors plage avant la première mesure valide | La valeur sauvegardée valide et l’indicateur sont conservés. |
| 20 402 premières mesures valides après la série d’erreurs | Reprise réussie, y compris après changement du mode d’alimentation simulé. |
| 40 804 mesures suivantes | Résultats et état simulé conformes à l’original sur les cas examinés. |
| Sauvegarde incohérente et première mesure invalide | La valeur interne 255 reste observable dans le modèle jusqu’à une mesure valide. |
| Indicateur déjà effacé, hors charge | 18 reste à 18 malgré une estimation de 79. |

Ces essais excluent le démarrage complet, les interruptions et la production des mesures. La V3 reporte aussi l’actualisation des seuils de voyant tant que la première estimation reste invalide. L’effet sur les alertes matérielles n’est pas vérifié.

### Récupération après échec

L’interface locale de GG propose une nouvelle tentative si elle reconnaît le mode de démarrage, ou la récupération Avnera si le casque apparaît en 170D:0101. Aucun moyen confirmé de forcer cet état sur le casque 12AE resté invisible après un flash raté. Aucune preuve de restauration autonome pour cette révision. Une confirmation constructeur ou un essai de récupération sur une unité de test identique reste nécessaire avant d’envisager une installation.

Les sections suivantes retracent les prototypes précédents.

## Variante 2 en simulation uniquement

Le premier simulateur simplifiait la retenue et les indicateurs de comparaison. Un second interpréteur a repris ces instructions en s’appuyant sur des [notes relatives à une architecture Avnera apparentée](https://github.com/Prehistoricman/AV7300/blob/master/Instruction%20set%20notes.txt). La correspondance exacte avec la puce du casque reste à démontrer.

La variante 2 conserve la restauration de la jauge d’origine. Elle change uniquement une branche de la comparaison dans une copie en mémoire. Elle suppose que 0xED6F est non nul au premier calcul. Aucun fichier à installer n’a été produit.

| Essai du modèle | Résultat |
|---|---|
| Première estimation, indicateur actif et ancienne jauge valide | 51 712 combinaisons. De 0 à 100, la nouvelle estimation est acceptée. De 101 à 255, la précédente est conservée. |
| Indicateur inactif, estimations valides | 20 402 comparaisons identiques au code d’origine dans ce modèle. |
| 18 enregistrés, estimation 79, débranché | 79 si l’indicateur est actif, 18 sinon. |
| 18 enregistrés, première estimation 255 puis 79, débranché | La jauge reste à 18. L’occasion de la corriger est perdue après le premier essai. |

Le démarrage complet, la mesure physique et les cas où la sauvegarde est corrompue ne sont pas validés. Les comptages portent sur des entrées simulées, sans essais sur le casque. Les sections suivantes sur la valeur temporaire 255 concernent la première variante.

### Récupération dans GG

Le code d’interface de GG (render/36.js dans app.asar) et ses traductions confirment une boîte de récupération Avnera pour les identifiants génériques 170D:0100 et 170D:0101. Pour le casque 170D:0101, GG propose de sélectionner le modèle, puis attend sa reconnexion sous son identité habituelle. Il peut présélectionner le premier modèle de la liste. Vérifier le modèle exact est essentiel. La présence de 1038:12AE seule ne déclenche pas ce parcours. L’existence du dialogue ne garantit pas que le matériel l’atteindra en cas de panne.

## Compatibilité Avnera vérifiée dans GG

Le fichier avnera-bootloader.edevice (22 065 octets) contient un descripteur opaque. Sa liste interne de modèles n’a pas été lue. La confirmation vient de la base locale de GG, apps/engine/db/database.db, en lecture seule avec prise en compte du journal SQLite.

La table avnera_boot_devices contient quatre associations dont celle de l’Arctis 7 concerné. Pour cette ligne, tx_product_id et tx_pid_for_update valent 1038:12AD. Les champs rx_product_id et rx_pid_for_update valent 1038:12AE. Les deux indicateurs de mise à jour valent zéro. La table physical_devices indique la version 1.19.0.0 pour le casque et bootloader_mode à zéro pour les deux appareils. Le nom USB peut donc inclure « Bootloader » sans que GG ait enregistré un mode de secours actif.

GG répertorie séparément avnera_tx (170D:0100) et avnera_rx (170D:0101) sous le nom Bootloader Device. Aucune trace de ces deux identifiants n’a été trouvée dans les clés USB Windows et le journal setupapi.dev.log consultés. Ces sources ne couvrent pas forcément tout l’historique. La table ne démontre pas que ce casque passe automatiquement sur 170D:0101 si clientRun est corrompu.

Conclusion : prise en charge de cette paire par le mécanisme Avnera de GG confirmée. Récupération autonome après échec de démarrage non démontrée. Aucune commande au matériel pendant cette vérification.

## Indépendance du démarrage et récupération

Les deux images RX Arctis 7 de GG (dossiers 272110177 et 272110254) ont chacune 19 767 octets après extraction. Les 11 différences se limitent aux métadonnées de version et à un octet du descripteur USB, en position 0x469F. Les sections clientInit et clientRun sont identiques entre les deux variantes. Leur nom USB est identique alors que les identifiants sont 1038:1261 et 1038:12AE. L’identité USB peut donc être décrite par le fichier de mise à jour.

Dans l’image 12AE, clientInit et clientRun sont des sections distinctes du même fichier. Le prototype touche uniquement clientRun. Le début des deux sections contient le même saut apparent vers 0xBB60. Ce constat est compatible avec des programmes chargés successivement au même emplacement. Il ne prouve ni une séparation physique ni la protection de clientInit lors d’une mise à jour. Certains appels semblent viser du code externe aux sections. Sa fonction de secours éventuelle reste inconnue.

GG contient un profil générique avnera-bootloader.edevice. L’image secondary_fw_avnera.ef est identifiée par son fichier version.json comme destinée à l’Arctis Pro Wireless. Elle ne constitue pas une sauvegarde de cet Arctis 7.

Si GG reconnaît encore le casque et propose une mise à jour officielle, une nouvelle tentative est envisageable. Si le démarrage échoue avant la détection USB, aucune restauration indépendante vérifiée pour cette révision n’a été identifiée. Un programme défectueux mais accepté peut aussi ne jamais déclencher un secours prévu pour une image absente. Le bouton de réinitialisation décrit par [SteelSeries](https://support.steelseries.com/hc/en-us/articles/4715903663373-Arctis-7-Won-t-Turn-On-Charge) ne constitue pas une procédure documentée de réinstallation du firmware.

## Contrôle en direct après branchement USB

Windows détecte simultanément le récepteur 1038:12AD et le casque 1038:12AE. Ce dernier annonce « SteelSeries Arctis 7 Bootloader », révision USB 0x0119, pilote HidUsb, code de problème 0. Une seule interface HID (0) présente deux collections constructeur.

| Page HID | Rapports déclarés, identifiant compris |
|---|---|
| 0xFFC0 | 0x06, entrée et sortie de 20 octets |
| 0xFF00 | 0xFF, entrée de 5 octets et rapport de fonctionnalité de 64 octets. 0xFD, entrée de 64 octets |

Ces caractéristiques concordent avec le descripteur inclus dans l’image officielle RX entre 0x4743 et 0x47C2. Le nom USB ne démontre donc pas que le casque tourne dans un mode de secours indépendant. La révision déclarée ne vérifie pas le contenu de la mémoire installée. La lecture des descripteurs ne permet pas de tester une restauration après corruption. Aucun rapport de commande envoyé, aucun redémarrage ni flash.

## Résultat

La demande HID `06 18` renvoie la jauge mémorisée. Aucun appel direct au calcul de charge n’a été identifié dans les branches de commande examinées. Le changement de mode de transfert USB sur le PC conserve la même demande. Les observations sont compatibles avec une jauge qui refuse une hausse tant que le casque ne détecte pas une alimentation externe.

## Repères vérifiables

Les positions ci-dessous comptent les octets de l’image, à partir de zéro. Chaque ligne des fichiers .ff et .ef représente un octet en hexadécimal avant le commentaire. Les adresses de travail sont déduites des instructions et des destinations de branchement, sans symboles de débogage.

| Image | Position | Lecture du code |
|---|---|---|
| Récepteur TX, .ff | 0x1780–0x17CD | Sélection de commande. Les soustractions cumulées 1 + 8 + 7 + 4 + 4 donnent 24, soit 0x18. |
| TX | 0x1767 | Test de connexion puis réponse locale si déconnecté ou transmission au casque. |
| Casque RX, .ef | 0x1DA6–0x1E05 | Sélection de commande. Les décalages 9 + 7 + 8 donnent 0x18 et conduisent à 0x1CB1. |
| RX | 0x1CB1–0x1CBC | Lecture de 0xEDEC puis saut vers la construction de la réponse à 0x1D6B. |
| RX | 0x23FA–0x255B | Calcul probable de charge. Un bit de 0xF303 détermine le drapeau 0xEED7. La comparaison et ce drapeau conditionnent la mise à jour de 0xEDEC vers 0x2521. Les seuils 50 et 20 suivent. |
| RX | 0x121C, 0x1624, 0x1A45 | Trois appels directs repérés vers cette routine. Aucun dans le gestionnaire de lecture de la jauge. |
| RX | 0x44D3–0x44FF | Section batparams propre au casque. |

## Limites et test pratique

Le sens électrique du bit de 0xF303 reste à confirmer. Les appels indirects et les fonctions en mémoire interne de la puce ne sont pas entièrement couverts. Aucune commande inconnue n’a été envoyée.

Lors de la prochaine charge sur secteur, allumer le casque avant de retirer le câble. Si le voyant change, cela montrera que le PC est dispensable pour actualiser la jauge dans ces conditions.


## Vérification des déclenchements indirects

Dans le fichier .ef, les destinations des sauts dans clientRun correspondent aux positions dans l’image après soustraction de 0xADF9. Cette correspondance a été vérifiée sur les branches ci-dessous. Il s’agit d’une reconstruction statique.

| Origine probable | Chemin vers le calcul en positions de fichier |
|---|---|
| Initialisation | Appel à 0x121C vers 0x23FA |
| Événement interne 0xB5 | 0x15AC produit l’événement. La branche à 0x1F41 rejoint 0x1AFC, qui appelle 0x15B7. Les branches y convergent vers 0x1624 puis 0x23FA. |
| Événement interne 0x53 | 0x27EB produit l’événement. La branche à 0x1F22 rejoint 0x1A45, qui appelle 0x23FA. La fonction à 0x27F2 enregistre apparemment le rappel 0x27EB. |

Le code installe l’adresse de rappel correspondant à 0x15AC vers 0x114D. L’un des cas du gestionnaire 0xB5 appelle aussi 0x27F2 à 0x1601. Ces événements semblent donc liés au fonctionnement interne du casque.

La commande HID 06 53 emprunte un autre chemin. La branche à 0x1DFB rejoint 0x1D79, écrit un paramètre à 0xED6A puis appelle 0x23C6. Cette fonction se termine à 0x23F9, juste avant le calcul. La commande ne constitue donc pas un équivalent de l’événement interne 0x53. Aucune commande de modification n’a été testée.

Même si un événement relance le calcul, la branche 0x250C–0x2521 peut conserver la valeur précédente selon le sens de la variation et le drapeau 0xEED7, dérivé de 0xF303 à 0x2406. Le lien avec la présence de l’alimentation est probable, mais son sens physique reste à confirmer. Aucun chemin de commande radio examiné ne permet de garantir la correction de la jauge.

## Comment le casque distingue les deux états d’alimentation

Dans clientRun, à 0x23FA, le calcul charge une mesure de 16 bits depuis 0xB47A–0xB47B. Les seuils 4180 et 4120 dans une branche, 3750 et 3650 dans l’autre, sont compatibles avec une tension en millivolts. L’unité est déduite et aucune tension n’a été mesurée directement.

À 0x2403, le code efface 0xEED7. À 0x2406, la séquence E8 03 F3 61 98 61 teste vraisemblablement le deuxième bit de 0xF303. Selon le résultat, elle saute à 0x246D ou passe par 0x240E pour mettre 0xEED7 à 1. Le drapeau sert à sélectionner une courbe puis à décider si la jauge peut évoluer dans le sens proposé. Cette lecture est compatible avec un indicateur matériel d’alimentation. Elle ne permet pas de distinguer présence de tension USB, état du chargeur ou autre signal de la puce.

Le relevé des accès directs dans l’image .ef donne 15 lectures de 0xF303, dont 6 suivies du test 61. Les 11 écritures directes identifiées sont précédées de constantes 0x08 (4 fois) ou 0x10 (7 fois). Aucune ne positionne explicitement le masque présumé 0x02. Ces accès ne prouvent pas que le registre est entièrement en lecture seule. Les deux seules écritures directes identifiées à 0xEED7 sont dans le calcul lui-même. Aucune commande radio examinée ne permet de sélectionner ce mode. L’analyse ne couvre pas le code en ROM ni tous les accès indirects.

Test discriminant sans PC : quand la jauge est bloquée, laisser le casque allumé et le rebrancher brièvement au chargeur mural. Relever la couleur après débranchement. Si la jauge change, une connexion de données au PC n’est pas indispensable dans ce cas. Si elle ne change pas, tester aussi un démarrage alors que le chargeur est déjà connecté.

## Prototype hors ligne pour la première estimation

Le prototype modifie une copie de travail de l’image clientRun du casque uniquement. Il remplace huit octets entre 0x2960 et 0x2967 après la lecture de la jauge sauvegardée. Il positionne en RAM l’indicateur présumé de première mesure à 0xED6F puis rejoint le traitement existant de la valeur absente à 0x296C. Le premier passage dans la routine de calcul devrait alors accepter la nouvelle estimation même si elle est supérieure à la précédente. La routine remet l’indicateur à zéro à 0x2555.

La comparaison binaire confirme que tout le reste de l’image est identique, y compris la routine de mesure, les accès directs à 0xF303 et la section batparams. Aucun changement dans le récepteur. La copie est une image de travail brute, sans validation du format de mise à jour. Ne pas la flasher.

### Essai du modèle

Un interpréteur partiel des instructions supposées a testé 101 anciennes valeurs × 101 estimations × 2 états, soit 20 402 cas. Pour chaque cas, il a vérifié la prise en compte de la première estimation puis le retour au chemin de comparaison ordinaire à la mesure suivante. Exemple simulé : 18 puis 79 donne 79 au premier calcul. Le modèle fournit la nouvelle estimation en entrée, il ne la mesure pas.

### Ce qui reste incertain

Les tests couvrent des fragments du code et reposent sur une interprétation des instructions. Ils ne reproduisent ni le démarrage complet, ni les interruptions, ni la partie du programme en ROM. Le prototype suppose que l’initialisation réussit et que la valeur provisoire 0xFFFF reste interne jusqu’à la première estimation. Un démarrage interrompu, une autre lecture de la jauge entre les deux étapes ou une première mesure instable pourraient fausser l’affichage ou les alertes. Aucun test matériel ne garantit l’absence d’effet indirect sur les fonctions de batterie.
