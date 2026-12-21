# Arctis 7 RX — Analyse directe de HandleAvneraCmd

**Résultat.** Le gestionnaire repère un format .ef et comporte un chemin de recherche du fabricant Avnera. Il reste impossible d’attribuer avec certitude un transport d’écriture au casque 12AE dans son état USB ordinaire. Le nouveau contrôle est uniquement hors ligne.

## Chaîne observée

Analyse statique de SSEdevice.dll 2.2.1.0 (SHA-256 6536e6fbbd87737f86c75e6a6953e665ec66b2ba425a9b93c969e359d4d276f5), via les exports et références de code. La DLL a été lue comme un fichier, sans exécuter ses fonctions. Les adresses suivantes sont relatives à cette version.

- La fonction HandleAvneraCmd à 0xCC80 répartit huit sélecteurs internes. Ils ne constituent pas des identifiants de rapports HID.
- La branche interne 4 atteint une routine à 0x20E0. Elle appelle une recherche de périphérique à 0x3B30 avant de traiter le fichier. Cette recherche tient compte du VID 170D, d’un PID fourni en paramètre et de la page HID FF00. Aucun PID fixe 0101 n’est établi pour ce chemin. L’identifiant 12AE de la base GG ne permet donc pas de conclure que toute la mise à jour se déroule en 12AE.
- À partir de 0x2290, le lecteur distingue les suffixes ef et ff et lit un octet hexadécimal par ligne. Les branches S325 repérées ailleurs dans la fonction ne décrivent pas ce lecteur.
- Le chemin ef comporte un décompte par groupes de 4096 octets et une boucle de 16 emplacements de 256 octets. Un appel indirect à 0x2C8B utilise un tampon de 263 octets. Une taille interne ne donne pas à elle seule une trame USB.
- Pour la table virtuelle HIDLib examinée, le chemin correspondant contrôle la longueur du rapport contre les capacités HID avant l’appel Windows. La résolution de cette table reste conditionnelle, sans trace d’exécution de GG sur le casque. Voir la définition de [FeatureReportByteLength](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidpi/ns-hidpi-_hidp_caps).

## Vérifications effectuées

La nouvelle commande rx-layout analyse le descripteur HID inclus dans les deux fichiers locaux connus en contrôlant leurs empreintes. Elle vérifie aussi l’empreinte de la DLL avant d’utiliser le résultat statique ci-dessus. Elle n’ouvre aucun périphérique et ne construit aucun paquet de programmation.

| Collection | Rapport | Fonction | Longueur avec ID |
|---|---|---|---:|
| FF00 | FF | Feature | 64 |
| FF00 | FF | Input | 5 |
| FF00 | FD | Input | 64 |
| FFC0 | 06 | Input et Output | 20 |

Les deux images donnent le même écart. Ce résultat écarte une correspondance directe entre ce tampon et le rapport Feature ordinaire, sans démontrer un défaut de la V15. La présence d’une identité transitoire ou d’une couche de transport supplémentaire reste à vérifier.

## Utilisation sans matériel

Le patch cumulatif Avnera-RX-layout.patch cible la version d’origine du dépôt utilisée pour les contrôles précédents. Il inclut les modifications précédentes. Ne pas le superposer aux anciens patchs. Le contrôle d’application Git, la compilation Python et l’exécution isolée de la commande du parseur ont été testés. Le programme complet du dépôt n’a pas été lancé.

La version autonome rxlayout.py ne nécessite que Python et la DLL déjà installée sur ce PC. Depuis le dossier outputs, sous PowerShell, lancer la commande suivante.

```powershell
python -I -X utf8 .\rxlayout.py (Get-Item .\*V15*.ef).FullName
```

Le code 3 indique un écart de tailles, le code 2 une référence non reconnue et le code 4 une taille identique sans validation d’écriture. Aucun résultat n’autorise un flash. La procédure de changement d’identité, les réponses de confirmation et le retour après interruption ne sont pas établis pour cet exemplaire.
