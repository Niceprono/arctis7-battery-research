# Arctis 7 2019 — Chemin de mise à jour du casque 1038:12AE

**Conclusion.** Le composant Windows qui traite les commandes Avnera est identifié. La séquence USB propre à la programmation du casque reste inconnue. Aucune écriture ni communication USB pendant cet examen. Le contrôle local de la V15 ne démontre pas que le casque peut démarrer avec cette image.

## Ce que montrent les fichiers du PC

| Source | Résultat | Limite |
|---|---|---|
| Base GG, table avnera_boot_devices | La ligne du couple 1038:12AD et 1038:12AE conserve les deux identifiants pour la mise à jour. Les deux champs de paramètres valent zéro. | Cette table ne décrit pas les états USB intermédiaires. |
| Manifeste du produit 272110254 | arctis_7_2018_rx, version 1.19.0.0. Le dossier contient un seul fichier .ef. | L’existence de ce fichier ne prouve pas que GG accepte une image externe. |
| SteelSeriesEngine.exe 111.0.0.0 | La table des imports désigne DeviceLib_SendCommand et DeviceLib_SetSSERetCallbackForAvnera dans SSEdevice.dll. | Les imports seuls ne permettent pas d’identifier les données envoyées. |
| SSEdevice.dll 2.2.1.0 | L’analyse statique montre une chaîne d’appels directs entre DeviceLib_SendCommand, DeviceLib::SendCommand et DeviceLib::HandleAvneraCmd. Ce dernier fait référence aux fonctions de recherche de périphérique et de notification de progression du firmware. | Le gestionnaire est commun à Avnera. Les branches propres à la carte 12AE ne sont pas identifiées. |
| Messages de diagnostic de la DLL | Les références directes aux messages « Erasing firmware », « Writing firmware blocks » et « Running firmware CRC check » ont été retrouvées dans FlashFirmwareFizz. | Attribuer ces phases à Avnera à partir de ces chaînes serait une erreur. |
| Journaux GG conservés | Quatre erreurs de lecture de version du 12AE, sans mise à jour complète consignée. | Aucun échange USB de programmation exploitable. |

## Ce que le test HID antérieur établit

Windows a reçu 64 octets en réponse à une lecture standard du rapport de fonctionnalité FF sur la collection FF00. Aucun rapport spontané des deux collections pendant les deux fenêtres de cinq secondes. Cette lecture n’indique ni le format d’un bloc à programmer, ni un accusé de réception de flash. Le nom USB « SteelSeries Arctis 7 Bootloader » existe aussi sous l’identité ordinaire 12AE. Aucun passage en 170D:0101 n’a été observé.

## Conséquences pour Avnera Rescue

Les commandes de diagnostic RX restent isolées du chemin de réparation TX. Le [dépôt Avnera Dongle Rescue](https://github.com/9acker/avnera-dongle-rescue/blob/main/docs/devices.md) exclut les images RX de son périmètre. Le 12AD, pris en charge côté récepteur USB, ne constitue pas une référence de programmation pour le 12AE.

Pour implémenter le transport RX, il manque une spécification constructeur ou une trace de référence d’une mise à jour officielle réussie du 12AE. Cette référence devrait permettre de distinguer les identités successives, les échanges de données et de statut, la confirmation finale et le traitement d’une interruption. Elle ne suffirait pas à elle seule à prouver qu’une V15 personnalisée est acceptée. La [procédure officielle](https://support.steelseries.com/hc/en-us/articles/26712865249677-How-do-I-update-the-firmware-software-on-my-supported-SteelSeries-headset) décrit la mise à jour proposée par GG et ne documente pas d’import local. Aucun flash à déclencher pour produire une trace dans le cadre de cette analyse.

## Références locales

Empreintes SHA-256 des fichiers examinés, pour distinguer cette installation d’une version ultérieure.

- SteelSeriesEngine.exe — 2c5f49ad40385582760dddd80998f8973c6678319ef466653939f0c27f57bfa2
- SSEdevice.dll — 6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5
- arctis-7-2018-rx.edevice — 6ab6068f9ce7e5a3bfe3be7f374759eef07bb649b0832c45befa5ea79e3f1793
- avnera-bootloader.edevice — b4b461b59c8f3ca814274368c8d25ebfd97f97206282137246b275b13b75284b
