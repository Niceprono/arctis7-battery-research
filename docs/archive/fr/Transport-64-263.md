# Résultat complémentaire — chemin de transition et capacité HID

Le passage temporaire à une identité Avnera est étayé pour la branche étudiée. Le PID provient de données fournies à cette branche. La base GG nomme 170D:0101 avnera_rx et 170D:0100 avnera_tx. L’affectation de 0101 au profil de mise à jour effectif du 12AE reste à vérifier.

Sur le chemin de recherche à 0x3B30 de SSEdevice.dll 2.2.1.0, quand le VID initial diffère de 170D, GG recherche FF00:0001, soumet un rapport de fonctionnalité de 64 octets, puis attend une nouvelle référence HID sous 170D, également FF00:0001. Il interrompt cette branche si la recherche échoue. Aucun rapport de changement de mode n’a été envoyé. L’identité USB en fonctionnement normal n’indique pas celle de la phase suivante.

## Deux tailles possibles sur une même collection

Dans HIDLib, le chemin d’envoi étudié compare la taille à FeatureReportByteLength et exige l’égalité. Le chemin de lecture accepte une taille inférieure ou égale. Après la recherche Avnera, deux demandes de lecture de 64 octets suivent des appels de 263 octets sur la même référence. La différence des longueurs n’implique donc pas un découpage. La valeur 263 reste une attente déduite du code de GG. Un relevé réel des capacités de 170D:0101 est nécessaire pour la confirmer.

## Relevé local

18:01:01 Capacités HID Windows, identifiant de rapport inclus
1038:12AE FF00:0001  Input 64  Output 0  Feature 64
1038:12AE FFC0:0001  Input 20  Output 20  Feature 0
Aucune collection 170D:0101 FF00:0001 observée. Capacité inconnue.

Capacites-HID-RX.py interroge les données HID déjà décrites à Windows. Il ne transmet aucun rapport. Son option --watch 60 observe les changements pendant une minute sans déclencher la bascule. Même si une collection générique apparaît, son VID et son PID seuls ne prouvent pas qu’elle appartient à ce casque. Le test ne prouve ni l’acceptation d’une écriture ni la possibilité d’un retour autonome.

Aucune des 18 images .ef et .ff locales examinées ne contient l’identifiant USB générique RX sous forme de paire brute dans l’ordre des octets d’un descripteur. Aucun historique Windows correspondant n’a été trouvé. Une représentation différente ou une description dans la ROM reste possible.

---
# GG et Arctis 7 — À quel appareil vont les 263 octets ?

**Conclusion.** Dans la branche Avnera étudiée, GG sélectionne une référence de périphérique sous le VID 170D avant les appels de 263 octets. Aucune division de ces tampons en rapports HID de 64 octets n’est visible. Le PID 0101 est plausible pour le casque, sans observation directe de la transition.

## Éléments vérifiés sur le PC

Analyse statique de SSEdevice.dll 2.2.1.0, empreinte SHA-256 6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5. Les positions sont relatives à cette DLL. Aucun appel à la DLL, aucune interaction USB, aucune écriture sur le casque.

1. La branche qui reconnaît les fichiers .ef et .ff appelle la routine de sélection à 0x3B30 avant de lire le fichier. Si le VID est déjà 170D, cette routine garde la référence initiale.
2. Dans l’autre cas, la routine cherche la collection FF00, usage 1, sur le périphérique initial. Le premier appel utilise une longueur de 64 octets. La recherche suivante porte sur le VID 170D avec un PID fourni par le profil. Le retour en erreur empêche de poursuivre la branche.
3. Les 23 sites d’appel relevés dans la routine à 0x20E0 pour cette méthode de transfert utilisent tous la référence de sortie de la sélection et une longueur de 263 octets. Il s’agit du nombre de sites dans le programme, pas du nombre de paquets d’une mise à jour.
4. Dans la réalisation Windows HIDLib examinée, la longueur est comparée à FeatureReportByteLength. Une différence arrête cette opération. À égalité, un seul appel de contrôle Windows prend le tampon entier. Les nouvelles tentatives dans la classe de base gardent la même longueur. Ceci concerne les rapports HID, pas la segmentation physique des transactions USB par Windows.

## Ce qui reste à établir

La base GG conserve 1038:12AE comme cible RX initiale et nomme 170D:0101 avnera_rx, tandis que 170D:0100 désigne le côté TX. La première information n’exclut donc pas un changement temporaire d’identité. Ni la valeur effective du PID au moment de l’appel ni les descripteurs du mode 0101 de ce casque n’ont été observés. Ce chemin logiciel ne prouve pas que le mode de récupération fonctionne lorsque le programme principal est endommagé.

Le diagnostic rx-layout a été retesté sur le fichier officiel et sur la V15. Ils présentent tous deux un maximum Feature de 64 octets pour FF00 en 12AE. Le code 3 signale que le transfert direct de 263 octets ne correspond pas à cette interface. Le diagnostic ne tente pas de bascule. Le patch cumulatif Avnera-RX-layout.patch a été testé sur une copie du fichier cli.py du dépôt d’origine, en isolant le parseur et la commande hors ligne.

Référence sur la [longueur des rapports HID sous Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidpi/ns-hidpi-_hidp_caps).
