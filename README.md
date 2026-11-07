<p align="center"><img src="assets/untech-logo.png" alt="UNTECH" width="320"></p>

# UNTECH Total Security

Suite de sécurité tout-en-un pour Windows, en français, aux couleurs d'**UNTECH – Univers Des Nouvelles Technologies**.

![Tableau de bord](assets/apercu-tableau-de-bord.png)

## Architecture

| Composant | Rôle |
|---|---|
| **Service Windows « UNTECH Total Security »** (`UntechTotalSecurity.exe --service`) | Démarre avec Windows, avant toute ouverture de session, avec les droits SYSTEM. Il assure la protection en temps réel pour **tous les comptes** : dossiers surveillés de chaque utilisateur et programmes lancés. Il gère aussi les analyses programmées, les clés USB, les mises à jour automatiques et la quarantaine (`C:\ProgramData\UNTECH Total Security`). Windows le redémarre automatiquement s'il s'arrête. |
| **Icône de notification** (`--tray`, lancée à chaque ouverture de session) | Logo UNTECH près de l'horloge, avec une pastille orange ou rouge en cas de problème. Le menu permet d'ouvrir l'interface, lancer une analyse rapide ou accéder à la quarantaine. Elle affiche aussi les alertes du service. |
| **Interface** | Pilote le service par une connexion locale **authentifiée** (127.0.0.1 et clé secrète que seul le service génère). Les actions qui réduisent la protection (désactiver le temps réel, exclusions, restauration, clé VirusTotal) ne sont acceptées que si elles viennent de l'interface officielle installée dans `Program Files` (**autoprotection**). Fermer la fenêtre ne coupe pas la protection. |
| **Mode autonome** | Sans service (par exemple avec `lancer.bat`), l'interface fait tourner le même moteur elle-même. |

Le service est un service Windows natif : il dialogue directement avec le Gestionnaire de services (`untech/winservice.py`, sans pywin32). Il déclare correctement chaque état (démarrage, en cours, arrêt) et Windows le relance s'il s'arrête sur une erreur.

## Diagnostic
| Commande | Rôle |
|---|---|
| `UntechTotalSecurity.exe --self-test` | Vérifie l'exécutable : chiffrement, détection et quarantaine, communication avec le service, analyse des exécutables, logo, interface, icône de notification, fonctions Windows du service, YARA, AMSI. |
| `UntechTotalSecurity.exe --service-check` | Vérifie le service installé : état, connexion, protection en temps réel, moteurs, autoprotection. |
| `UntechTotalSecurity.exe --service-console` | Lance le moteur du service dans une console, pour voir ce qu'il fait. |

Ajoutez `--report rapport.txt` pour enregistrer le résultat (code de sortie 0 = tout fonctionne). Journaux : `C:\ProgramData\UNTECH Total Security\logs\service.log` (service), `%LOCALAPPDATA%\UNTECH Total Security\logs\interface.log` (interface). Les démarrages, arrêts et erreurs du service apparaissent aussi dans l'Observateur d'événements (journal *Application*, source *UNTECH Total Security*).

## Vérification automatique sur un vrai Windows
À chaque envoi sur GitHub, l'action *Construire et tester UNTECH Total Security* :
1. lance les tests, compile avec Nuitka, puis exécute **l'autodiagnostic de l'exécutable compilé** ;
2. crée l'installateur et **l'installe** en mode silencieux sur une machine Windows ;
3. vérifie que le **service démarre** et répond (`--service-check`, y compris l'autoprotection depuis l'exécutable officiel) ;
4. lance un **test de bout en bout** (`tests/windows_e2e.py`). Un autre programme ne peut pas désactiver la protection. Un fichier déposé dans Téléchargements et déclaré malveillant est mis en quarantaine. Un programme déclaré malveillant est arrêté dès son lancement, puis isolé. Aucun vrai logiciel malveillant n'est utilisé : on déclare malveillantes les empreintes de fichiers inoffensifs ;
5. **désinstalle** le logiciel et vérifie que le service et les fichiers ont disparu.

L'installateur, les rapports et le journal du service sont téléchargeables dans l'onglet **Actions**.

## Identité visuelle
Le design (couleurs, icônes, logo du menu, notifications, installateur) est généré à partir du logo `assets/untech-logo-original.jpg` :
```
python tools/apply_logo.py assets/untech-logo-original.jpg
```
Cette commande produit `assets/untech.ico` (icône de l'exécutable et de l'installateur, sur une tuile blanche lisible en thème clair comme sombre), les images de l'installateur et `untech/branding.py` (palette tirée du logo : cyan `#14b0ff`, bleu `#0557d2`, bleu nuit `#071937`, plus les images intégrées). Pour changer de logo, remplacez le fichier et relancez la commande.

## Fonctions

| Module | Ce qu'il fait |
|---|---|
| **Tableau de bord** | État global : protection en temps réel, Microsoft Defender, pare-feu Windows, dernière analyse, quarantaine, coffre-fort. |
| **Analyse antivirus** | Analyse rapide, complète, d'un dossier ou d'un fichier, avec **7 moteurs** combinés (voir ci-dessous). Résultats vérifiables sur VirusTotal en un clic. |
| **Moteurs de détection** | État de chaque moteur, mises à jour (automatiques ou manuelles), import d'empreintes ou de règles YARA, clé VirusTotal, ClamAV. |
| **Protection en temps réel** | Surveille Téléchargements et Bureau (ou vos dossiers) : chaque nouveau fichier est analysé dès que son téléchargement est terminé. **Chaque programme lancé** est aussi analysé ; s'il est dangereux, il est arrêté en quelques secondes et mis en quarantaine. |
| **Protection avancée** | Active en un clic les protections de Microsoft Defender qui **bloquent avant l'exécution** : 14 règles de réduction de la surface d'attaque (macros Office, scripts obscurcis, vol d'identifiants, pilotes vulnérables, clés USB non signées…), **accès contrôlé aux dossiers** (anti-rançongiciel), blocage des logiciels indésirables, protection réseau et protection cloud renforcée. **Protection web** pour tout l'ordinateur : DNS Quad9 ou Cloudflare qui bloque les sites malveillants et d'hameçonnage. |
| **Analyses programmées et clés USB** | Analyse rapide ou complète chaque jour ou chaque semaine (rattrapée si le PC était éteint), analyse automatique des clés USB et cartes mémoire dès leur branchement, menaces mises en quarantaine automatiquement. |
| **Exclusions** | Dossiers ou fichiers à ne pas analyser, et bouton « Toujours autoriser » sur un faux positif (reconnu par son empreinte). |
| **Archives** | Le contenu des fichiers `.zip` est analysé, y compris les archives imbriquées, avec une protection contre les « bombes zip ». |
| **Mises à jour logicielles** | Liste les logiciels obsolètes et les met à jour avec **winget**. Affiche la date des dernières mises à jour Windows. |
| **Quarantaine** | Fichiers chiffrés (inutilisables) ; restauration ou suppression définitive. |
| **Gestionnaire de mots de passe** | Coffre chiffré (scrypt + Fernet/AES-128-CBC + HMAC), recherche, générateur, copie avec effacement du presse-papiers après 30 s, verrouillage automatique après 10 min. |
| **Fuites de données** | Vérifie si un mot de passe a fuité (Have I Been Pwned, k-anonymat : le mot de passe n'est jamais envoyé) et audite tout le coffre : mots de passe fuités, faibles ou réutilisés. |
| **VPN** | Pilote **WireGuard for Windows** : import des fichiers `.conf` de votre fournisseur VPN (Proton VPN, Mullvad, IVPN…) ou de votre serveur, connexion et déconnexion en un clic, affichage de l'adresse IP publique et du pays. Coupure d'Internet si le tunnel tombe (*kill switch*, fourni par WireGuard). |
| **Contrôle parental** | Protégé par un **code parent**. **Sites web** : sites pour adultes et dangereux bloqués par le DNS familial Cloudflare (1.1.1.3), recherche sécurisée forcée (Google, Bing, DuckDuckGo, mode restreint YouTube), catégories (réseaux sociaux, jeux d'argent, jeux en ligne, rencontres, streaming) et sites au choix. **Temps d'écran** : plages horaires et limite par jour (semaine / week-end), avertissement 5 min avant la fin, puis verrouillage de la session ; « Accorder 30 min » avec le code. **Applications** : programmes bloqués toujours, ou seulement hors du temps autorisé. **Rapport** : temps d'écran sur 7 jours et événements. |
| **Nettoyage** | Fichiers temporaires (utilisateur et Windows), caches Chrome / Edge / Brave / Firefox, corbeille. |
| **Démarrage** | Liste les programmes lancés avec Windows ; désactivation et réactivation. |
| **Accès à distance** | Détecte TeamViewer, AnyDesk, VNC, ScreenConnect, NetSupport… et le Bureau à distance Windows (arnaques au faux support). |

## Les moteurs de détection

| Moteur | Ce qu'il apporte | Activation |
|---|---|---|
| **Empreintes SHA-256** | Reconnaît instantanément les malwares connus. Base **MalwareBazaar** (abuse.ch) complète, stockée en SQLite, et mise à jour automatiquement deux fois par jour. | Automatique ; bouton *Base complète* pour le premier téléchargement |
| **Microsoft Defender via AMSI** | Le moteur de Defender interrogé **en mémoire** (interface antimalware de Windows) : rapide, à jour, sans processus externe. | Automatique sous Windows 10/11 |
| **Règles YARA** | Reconnaît des **familles** de malwares, y compris des variantes jamais vues : règles intégrées (rançongiciels, voleurs de mots de passe) et plusieurs milliers de règles publiques *signature-base* de Florian Roth (licence DRL 1.1), mises à jour chaque semaine. | Automatique (module `yara-python`) |
| **ClamAV** | Antivirus libre et ses millions de signatures, interrogé via son service `clamd`. | Facultatif : installer ClamAV et démarrer `clamd` |
| **Analyse des exécutables** | Repère les programmes compressés ou chiffrés, l'injection de code, le « process hollowing », les enregistreurs de frappe… Les programmes dotés d'une **signature numérique valide** ne sont pas signalés. | Automatique (module `pefile`) |
| **VirusTotal** | Avis de **plus de 70 antivirus** sur chaque nouveau programme téléchargé ou lancé. Seule l'empreinte est envoyée, jamais le fichier. Une alerte de l'analyse des exécutables est annulée si VirusTotal ne trouve rien (moins de faux positifs). | Clé API gratuite à saisir dans *Moteurs de détection* (elle est chiffrée par Windows) |
| **Heuristiques** | Fichiers déguisés (`facture.pdf.exe`), caractère RLO, scripts PowerShell/BAT/VBS dangereux, commandes de rançongiciel. | Automatique |

En plus de ces moteurs, la **surveillance des programmes lancés** comble l'absence de pilote noyau : un malware qui démarre est arrêté en quelques secondes.

## Installer

### Option 1 – Construire UNTECH (recommandé)
1. Double-cliquez sur **`build.bat`**. S'ils sont absents, il installe lui-même **Python 3.12** et **Inno Setup 6** (via winget, inclus dans Windows 10/11). Il installe ensuite les dépendances, lance les tests, compile UNTECH en **code natif avec Nuitka**, exécute l'autodiagnostic de l'exécutable, puis crée **`dist\UNTECH-Total-Security-2.0.0-installation.exe`**. L'installateur installe le logiciel, crée et démarre le service Windows, et ajoute l'icône de notification au démarrage de chaque session. Au premier lancement, Nuitka propose de télécharger un compilateur C : acceptez.

Si le projet est sur GitHub, l'action *Construire UNTECH* produit l'installateur, téléchargeable dans l'onglet **Actions**. Elle le signe aussi si vous fournissez un certificat (voir ci-dessous).

### Option 2 – Lancer depuis le code source
Double-cliquez sur **`lancer.bat`**.

## Tester la détection
Le fichier de test standard **EICAR** est inoffensif et reconnu par tous les antivirus. Créez un fichier texte contenant la chaîne EICAR (voir <https://www.eicar.org/download-anti-malware-testfile/>) dans vos Téléchargements : UNTECH le bloque en quelques secondes.
Microsoft Defender peut le supprimer avant UNTECH ; c'est normal.

## À savoir
- **UNTECH complète Microsoft Defender, il ne le remplace pas.** Gardez Defender et le pare-feu Windows activés. UNTECH n'a pas de pilote noyau : il ne peut pas bloquer un programme *avant* son exécution comme le fait un antivirus commercial ; il l'arrête quelques secondes après son lancement.
- **Non inclus**, par rapport aux suites commerciales : serveurs VPN (il vous faut un abonnement VPN ou votre propre serveur WireGuard), localisation de l'enfant et assistance à distance.
- Pour désactiver des programmes de démarrage « Registre HKLM », lancez UNTECH en tant qu'administrateur.
- Données : `%LOCALAPPDATA%\UNTECH` (paramètres, signatures, quarantaine, coffre chiffré `vault.json`).
- **Mot de passe principal oublié = coffre irrécupérable.** C'est voulu.

## VPN : mise en route
1. Installez **WireGuard for Windows** : <https://www.wireguard.com/install/> (gratuit).
2. Chez votre fournisseur VPN, téléchargez un fichier de configuration **WireGuard** (`.conf`).
3. Dans UNTECH › **VPN**, cliquez sur *Importer un fichier .conf…*, puis sur *Se connecter*. Windows demande l'autorisation administrateur.

Les fichiers `.conf` contiennent une clé privée. Pendant la connexion, UNTECH les copie dans `C:\ProgramData\UNTECH\vpn`, un dossier que seuls les administrateurs peuvent lire.

## Contrôle parental : mise en route et limites
1. Dans UNTECH › **Contrôle parental**, choisissez un code parent, réglez les filtres, puis cliquez sur **Activer**. Windows demande l'autorisation administrateur pour appliquer les filtres web. UNTECH se lance alors automatiquement avec Windows.
2. **Le mieux** : donnez à votre enfant un **compte Windows standard** (non administrateur) et installez UNTECH sur ce compte. Il ne pourra pas retirer les filtres web (fichier `hosts` et DNS), qui demandent les droits administrateur.
3. **Limites honnêtes** :
   - Le temps d'écran et le blocage d'applications fonctionnent tant que UNTECH est ouvert. Un enfant à l'aise avec l'informatique peut le fermer depuis le Gestionnaire des tâches. Pour une protection plus stricte, combinez avec **Microsoft Family Safety**.
   - Un navigateur réglé sur « DNS sécurisé » (DNS over HTTPS) avec un autre fournisseur peut contourner le DNS familial.
   - Microsoft Defender signale parfois les modifications du fichier `hosts` : autorisez-les si c'est vous qui avez activé les filtres.

## Éviter les faux positifs sur UNTECH lui-même
Les antivirus se méfient des programmes Python empaquetés, inconnus et non signés. UNTECH réduit ce risque à chaque étape :

1. **Compilation native avec Nuitka**, au lieu de PyInstaller. Le code Python est traduit en C puis compilé. Il n'y a ni chargeur PyInstaller (dont la signature est souvent associée à des malwares) ni extraction dans un dossier temporaire.
2. **Installateur classique** (Inno Setup) dans `Program Files`, plutôt qu'un exécutable autonome qui se décompresse.
3. **Informations de version, éditeur et icône** intégrées à l'exécutable.
4. **Signature numérique** : l'exécutable, l'installateur et le programme de désinstallation sont signés avec le certificat **UNTECH Total Security**, avec un horodatage DigiCert. L'action GitHub signe automatiquement et vérifie chaque signature sur Windows. Le certificat actuel est **auto-signé** : Windows ne lui fait confiance que sur les ordinateurs où il est installé (voir [`signature/LISEZMOI.md`](signature/LISEZMOI.md) et le script `signature/faire-confiance-untech.ps1`). Pour une signature reconnue partout (fin de l'avertissement SmartScreen), il faut un certificat d'autorité. Il suffira de remplacer les deux secrets GitHub `SIGN_PFX_BASE64` et `SIGN_PFX_PASSWORD`. Options :
   - **Azure Artifact Signing** (Microsoft, environ 10 $/mois) : entreprises de l'UE, du Royaume-Uni, des États-Unis et du Canada ; particuliers seulement aux États-Unis et au Canada.
   - **Certum Open Source Code Signing** (environ 49 €/an) : au nom d'un développeur open source.
   - **SignPath Foundation** : gratuit pour les projets open source publics (l'éditeur affiché est alors SignPath Foundation).

   En local, `build.bat` signe si les variables `SIGN_PFX` (chemin du `.pfx`) et `SIGN_PASSWORD` sont définies.
5. **Si un antivirus signale malgré tout UNTECH**, déclarez un faux positif à son éditeur. Pour Microsoft Defender : <https://www.microsoft.com/wdsi/filesubmission> (choisissez *Software developer*). Le fichier `SHA256.txt` produit par l'action permet aux utilisateurs de vérifier l'installateur.

`lancer.bat` (exécution depuis le code source) reste une solution de secours sans aucun exécutable.

## Protection avancée : à savoir
- Les règles de Defender ne s'appliquent que si **Microsoft Defender est l'antivirus actif**. Elles sont officiellement prises en charge sur Windows 10/11 **Pro et Entreprise** ; sur l'édition Famille, certaines peuvent être ignorées.
- Si une règle bloque un logiciel légitime, Windows affiche une notification : décochez la règle concernée dans UNTECH. Les deux règles marquées ⚠ (« strict ») ne sont pas cochées par défaut, car elles bloquent plus souvent des logiciels légitimes.
- L'**accès contrôlé aux dossiers** empêche les programmes inconnus de modifier Documents, Images, etc. UNTECH s'ajoute lui-même à la liste des applications autorisées.
- La **protection web** remplace le DNS de vos cartes réseau. Si le contrôle parental utilise le DNS familial, c'est lui qui s'applique. Quand on le désactive, UNTECH rétablit votre protection web.

## Développement
```
python -m unittest discover -s tests -v
```
Structure : `untech/core.py` (moteur de protection), `service.py` (service Windows), `ipc.py` (communication authentifiée), `tray.py` (icône de notification), `branding.py` (identité visuelle générée), `untech/scanner.py` (orchestration des moteurs), `signatures.py` + `sigstore.py` (empreintes), `amsi.py`, `yara_engine.py`, `clamav.py`, `pe_analysis.py`, `virustotal.py`, `procmon.py` (programmes lancés), `defender.py`, `realtime.py`, `quarantine.py`, `vault.py`, `passwords.py`, `leaks.py`, `cleaner.py`, `system.py` (Windows), `gui.py` (interface tkinter).
