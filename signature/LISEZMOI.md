# Signature numérique d'UNTECH Total Security

`UntechTotalSecurity.exe`, l'installateur et le programme de désinstallation sont signés avec le
certificat **UNTECH Total Security** (auto-signé, usage : signature de code uniquement, valable jusqu'au
06/11/2031, horodatage DigiCert).

- Empreinte SHA-1 : `362A2DBC65FF550C7B1156D10B6CB93FC4E3D402`
- Certificat public : `untech-signature.cer`

## Faire confiance à la signature sur vos ordinateurs
**Le plus simple** : ouvrez PowerShell **en administrateur**, collez le contenu de
[`commande-confiance.txt`](commande-confiance.txt) (une seule ligne) et appuyez sur Entrée. La commande contient
le certificat public, vérifie son empreinte, puis l'ajoute aux autorités racines de confiance et aux éditeurs
approuvés. Il n'y a rien à télécharger.

**Avec le script** (si vous avez téléchargé le projet) : Ouvrez PowerShell **en administrateur** dans ce dossier, puis :
```
.\faire-confiance-untech.ps1
```
Le script vérifie l'empreinte du certificat, puis l'ajoute aux autorités racines de confiance et aux
éditeurs approuvés. Windows affiche alors « UNTECH Total Security » comme éditeur vérifié.
`-Retirer` annule l'opération. En entreprise, le certificat peut être déployé par stratégie de groupe
(GPO) dans les mêmes magasins.

## Limites
Le certificat étant auto-signé, les ordinateurs qui ne l'ont pas installé affichent toujours
« Éditeur inconnu » et l'avertissement SmartScreen. Pour une signature reconnue partout, il faut un
certificat d'une autorité de certification (Azure Artifact Signing, Certum, SignPath…) : il suffira de
remplacer les secrets GitHub `SIGN_PFX_BASE64` et `SIGN_PFX_PASSWORD`.

## Sécurité
La clé privée (`.pfx`) et son mot de passe ne sont **jamais** dans ce dépôt : ils sont stockés dans les
secrets GitHub du dépôt. Conservez-en une copie dans un gestionnaire de mots de passe. Toute personne
qui les possède peut signer des programmes au nom d'UNTECH.
