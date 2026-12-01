# Tests C dans une VM Windows VirtualBox

Le ticket **Implement Functional Testing #11 reste partiellement réalisé**.
Ce document regroupe la préparation, l'exécution, la lecture des résultats et
l'état des critères du ticket. Les 12 tests disponibles concernent le module
XOR ; ils ne valident pas l'application complète.

## Périmètre

Le lanceur compile et exécute les tests de la fonction existante
`xor_transform`, définie dans `common/src/xor.c`. Le code de test est en C
dans `common/tests/test_xor.c` et utilise des octets synthétiques avec des
résultats attendus connus. Les assertions fonctionnelles restent actives
même lorsque `NDEBUG` est défini.

Cette campagne couvre le module commun isolé. Elle ne lance aucun programme
de `server/`, `controller/`, `implant/` ou `loader/` et ne valide pas leur
intégration, le transport TLS, le keylogger, l'extraction d'identifiants, la
persistance ou l'évasion. Elle n'ouvre aucune connexion réseau.

## État des critères d'acceptation du ticket #11

| Critère du ticket | État | Preuves disponibles et limites |
|---|---|---|
| Tests unitaires des différents modules | Partiel | 12 cas sur `common/src/xor.c` ; autres modules non couverts |
| Tests d'intégration contrôleur–agent | Non couvert | Aucun test de cette communication dans le lanceur |
| Exécution des commandes et gestion des erreurs | Partiel | Arguments invalides du module XOR et erreurs du lanceur pris en charge ; commandes applicatives non testées |
| Interruptions de connexion et reprise | Non couvert | Aucun test réseau ou de reconnexion |
| Validation du système dans une VM Windows | Non réalisée | Procédure disponible ; matrice VirtualBox encore à `NOT_RUN` |
| Documentation des résultats et limites | Disponible pour XOR | Rapports automatiques, catalogue et limites ; pas de résultats pour les autres modules |
| Procédure reproductible pour la démonstration finale | Partiel | Procédure reproductible de la suite XOR ; démonstration de l'ensemble du projet non couverte |

Le statut du ticket ne doit pas être déduit du seul nombre de tests réussis.
Une campagne sur l'hôte Windows ne constitue pas une campagne dans la VM.

## Organisation

| Emplacement | Rôle |
|---|---|
| [`common/src/xor.c`](../common/src/xor.c) | Fonction réelle testée |
| `common/include/xor.h` | Contrat de la fonction |
| [`common/tests/test_xor.c`](../common/tests/test_xor.c) | Cas de test natifs en C |
| `scripts/test-windows.ps1` | Compilation, exécution bornée et rapports |
| `build/tests/<campagne>/` | Exécutable propre à la campagne, journaux et preuves |
| `lab/test-matrix.csv` | Matrice des configurations de VM à compléter |

Le lanceur n'appelle pas `make all`. Le Makefile global construit d'autres
composants dont les dépendances ne sont pas toutes disponibles sous Windows.

## Catalogue des cas

| ID | Propriété vérifiée |
|---|---|
| `XOR-01` | Encodage connu : `0x41 XOR 0x01 = 0x40` |
| `XOR-02` | Décodage connu : `0x40 XOR 0x01 = 0x41` |
| `XOR-03` | Données binaires, clé répétée, résultat connu et aller-retour |
| `XOR-04` | Résultat attendu pour les 256 valeurs possibles d'un octet |
| `XOR-05` | Une clé contenant l'octet zéro laisse les données inchangées |
| `XOR-06` | Longueurs de 0 à 9 octets, aller-retour et gardes autour des tampons |
| `XOR-07` | Encodage et décodage dans le même tampon |
| `XOR-08` | Longueur nulle acceptée avec des tampons nuls et une clé valide |
| `XOR-09` | Clé nulle refusée sans écriture |
| `XOR-10` | Clé de longueur nulle refusée sans écriture |
| `XOR-11` | Entrée nulle refusée pour une longueur non nulle, sans écriture |
| `XOR-12` | Sortie nulle refusée pour une longueur non nulle |

Les résultats attendus et les contrôles se trouvent dans le fichier de test.
Le lanceur vérifie que les 12 identifiants sont présents une seule fois et
que les totaux du JSON correspondent au code de sortie de l'exécutable.

## Préparer la VM

1. Utiliser une VM Windows 10 ou Windows 11 de laboratoire et relever son nom,
   son édition, son build et la référence du snapshot de départ s'il existe.
   Cette procédure ne restaure et ne modifie aucun snapshot automatiquement.
2. Copier la version du dépôt à tester dans un dossier local de la VM, par
   exemple `C:\lab\fsociety`. Un dossier partagé VirtualBox peut servir au
   transfert ; effectuer ensuite la compilation et les tests depuis la copie
   locale.
3. Vérifier la disponibilité de PowerShell 5.1 ou ultérieur et d'un des
   compilateurs pris en charge dans la session utilisée :

   | Choix | Commande attendue dans le `PATH` | Session |
   |---|---|---|
   | `msvc` | `cl.exe` | Terminal développeur Visual Studio/Build Tools |
   | `gcc` | `gcc.exe` | PowerShell avec la chaîne MinGW-w64 disponible |
   | `clang` | `clang.exe` | PowerShell avec Clang et les outils de liaison Windows configurés |

   Le script n'installe pas de compilateur. `auto` choisit un compilateur
   disponible ; utiliser une valeur explicite pour répéter une campagne avec
   la même chaîne d'outils.

   Un compilateur absent ou mal configuré doit produire une campagne `BLOCKED`,
   et non un résultat réussi.
4. Relever manuellement la protection active et sa version si ces données
   doivent figurer dans le compte rendu. La campagne ne désactive ni ne
   reconfigure la protection.

## Exécuter

Depuis PowerShell dans la VM, adapter le chemin du dépôt si nécessaire :

```powershell
Set-Location C:\lab\fsociety
powershell -NoProfile -File .\scripts\test-windows.ps1 -Compiler auto -EnvironmentLabel "Ma VM Windows - VirtualBox"
$testExitCode = $LASTEXITCODE
$testExitCode
```

Pour sélectionner MSVC et ajouter les informations relevées par l'opérateur :

```powershell
powershell -NoProfile -File .\scripts\test-windows.ps1 -Compiler msvc -EnvironmentLabel "VM Win11 - snapshot clean" -ProtectionLabel "Nom et version releves manuellement"
```

La session appelante doit déjà disposer de l'environnement du compilateur.
En particulier, `-NoProfile` conserve les variables d'environnement du
terminal développeur qui lance la commande.

Si une politique locale empêche l'exécution du script, consigner le blocage
et utiliser la procédure de scripts autorisée dans le laboratoire. Le
lanceur ne modifie pas cette politique.

Le code de sortie doit être relevé immédiatement après la commande, comme
dans l'exemple ci-dessus. Il est alors conservé dans `$testExitCode`.

| Code | Signification |
|---|---|
| `0` | Compilation et les 12 cas de test réussis |
| `1` | Au moins un contrôle de la suite C a échoué |
| `2` | La campagne est bloquée : compilateur absent, compilation impossible, délai dépassé, sortie invalide ou erreur du lanceur |

Le script compile seulement le module XOR et sa suite de tests, puis lance
le nouvel exécutable avec `--json`. Chaque campagne utilise un nouveau dossier
de sortie. Un échec de compilation ne doit donc pas lancer un exécutable d'une
campagne précédente.
Les délais de compilation et d'exécution sont bornés par le script.

Les valeurs par défaut sont de 60 secondes pour la compilation et de
10 secondes pour l'exécution. Les paramètres `-CompileTimeoutSeconds`
(1 à 600) et `-TestTimeoutSeconds` (1 à 120) permettent de les ajuster à la
VM. Une expiration reste un blocage de la campagne et ne devient pas un
résultat fonctionnel réussi.

Pour une compilation indépendante dans un environnement avec un shell POSIX
et `make` (par exemple un terminal MSYS2 configuré), la cible `make test-common`
compile et lance la même suite. Elle ne produit pas les quatre rapports
Windows. Dans PowerShell ou `cmd.exe`, utiliser le script PowerShell ci-dessus.

## Résultats et preuves

Le script indique le dossier `build/tests/<campagne>/` à conserver. Il contient :

| Fichier | Utilisation |
|---|---|
| `summary.md` | Lire le résultat global et le statut de chaque cas |
| `results.json` | Consulter les métadonnées, les empreintes des sources et les résultats structurés |
| `matrix.csv` | Examiner les résultats dans un tableur |
| `junit.xml` | Importer les résultats dans un outil de suivi des tests |
| `build.stdout.log`, `build.stderr.log` | Diagnostiquer une compilation échouée |
| `test.stdout.log`, `test.stderr.log` | Examiner la sortie du programme C |

Vérifier que le rapport concerne la campagne lancée, contient les 12
identifiants `XOR-01` à `XOR-12` et indique l'environnement réellement utilisé.

Les statuts distinguent `PASS`, `FAIL`, `BLOCKED` et `NOT_RUN`. Un compilateur
absent, un délai dépassé ou une sortie incohérente ne constitue pas une
réussite. Les résultats doivent être cohérents avec le code de sortie du
programme C et le nombre de cas effectivement exécutés.

Le JSON de campagne contient `schema_version`, `status`, `reason`, `observed`,
`declared`, `compiler`, `source_sha256`, `totals` et `tests`, ainsi que les
horodatages de début et de fin. Les empreintes SHA-256 portent sur les deux
sources C et l'en-tête utilisés. La section `compiler` conserve l'exécutable,
sa version observée et les options de compilation.

La version MSVC est relevée dans les métadonnées de `cl.exe` ; pour GCC et
Clang, elle provient de `--version`. Le champ `compiler.version_source`
précise cette origine. Les anciens rapports sans ce champ peuvent contenir
la version de l'éditeur de liens dans le champ MSVC : conserver ces rapports
historiques et effectuer une nouvelle campagne pour obtenir le relevé corrigé.

Les données de l'OS et du compilateur relevées par le lanceur sont des
observations. `EnvironmentLabel` et `ProtectionLabel` sont des déclarations
de l'opérateur : elles ne démontrent ni que Windows s'exécute dans VirtualBox,
ni qu'un antivirus est actif. Une campagne effectuée sur l'hôte local ne
valide pas une ligne de la matrice des VM.

Les sorties de `build/` sont ignorées par Git. Joindre explicitement le
dossier de campagne utile au dossier de démonstration ; un commit du code
ne conserve pas automatiquement les rapports.

## Compléter la matrice et reproduire

La matrice [`lab/test-matrix.csv`](../lab/test-matrix.csv) commence avec des
lignes `NOT_RUN`. Après une exécution réelle dans une VM, compléter la ligne
correspondante avec :

- le build Windows, le nom de VM et le snapshot utilisé ;
- la version du compilateur et les informations de protection relevées ;
- la révision du dépôt, le statut de la campagne et le chemin du rapport.

Les configurations non exécutées restent `NOT_RUN`. Un problème de
prérequis reste `BLOCKED` ; un contrôle fonctionnel incorrect reste `FAIL`.
Ne déclarer comme testées que les configurations effectivement utilisées.

Pour reproduire une campagne, conserver la même version des sources et des
tests, les éventuelles modifications locales, la version du compilateur et
la configuration de VM. Les horodatages et durées peuvent varier ; les
identifiants des cas et leurs résultats doivent être comparables.

La réussite de cette suite prouve les propriétés testées du module XOR.
Elle ne démontre ni sa confidentialité cryptographique, ni l'absence de
détection d'autres programmes, ni la couverture complète de l'issue de
tests fonctionnels du projet.

## Dépanner une campagne

| Symptôme | Vérification |
|---|---|
| Compilateur introuvable | Vérifier le `PATH` de la session ; pour MSVC, utiliser son terminal développeur |
| Compilation impossible | Lire les deux journaux `build.*.log` et vérifier la présence des sources et des en-têtes |
| Délai dépassé | Conserver le rapport et consulter les journaux ; les limites configurables figurent dans la section d'exécution |
| Résultat JSON invalide ou incomplet | Consulter `test.stdout.log` et `test.stderr.log` ; conserver le statut bloqué |
| Script refusé par une politique locale | Consigner le blocage et utiliser la procédure de scripts autorisée du laboratoire |

## Vérifications déjà réalisées

La suite C a été compilée et exécutée localement sous Windows 11 avec MSVC :
12 cas réussis. Une compilation avec `NDEBUG` a aussi conservé les contrôles,
et une erreur volontaire dans une copie temporaire du module a été détectée.
Les essais de cette copie n'ont pas modifié l'implémentation du dépôt.

Ces vérifications ne constituent pas une exécution dans VirtualBox.
Les campagnes dans les VM, les chemins GCC/Clang et les critères non couverts
du tableau restent sans preuve de validation dans les livrables présents.
Aucune ligne de la matrice VM n'est remplie à partir du test local.

## Documents associés

- [Fonction XOR : contrat et limites](xor.md)
- [Matrice des environnements](../lab/test-matrix.csv)
- [Manifeste du laboratoire](../lab/manifest.md)
