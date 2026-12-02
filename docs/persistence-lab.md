# Étude de la persistance dans le laboratoire — issue #4

Cette étude porte sur un **programme de démonstration autonome**, sans accès
réseau, sans collecte de données et sans modification des paramètres de
démarrage de Windows. Elle sert à observer ce qui se passe lorsqu'un programme
autorisé est lancé à l'ouverture de session dans la VM du laboratoire. Elle ne
concerne pas l'agent du projet.

## Mécanismes étudiés

| Mécanisme Windows | Moment du lancement | Observation possible |
| --- | --- | --- |
| Dossier « Démarrage » | Ouverture de session de l'utilisateur | Entrée visible dans l'Explorateur et dans Autoruns. |
| Clé `Run` | Ouverture de session, à chaque fois | Entrée visible dans le Registre et dans Autoruns. |
| Tâche planifiée | Déclencheur configuré, par exemple ouverture de session | Tâche visible dans le Planificateur de tâches et dans Autoruns. |
| Service automatique | Démarrage du système, selon sa configuration | Service visible dans la console Services et dans Autoruns. |

Ces mécanismes ont des conditions de déclenchement différentes. **Redémarrer
avec Windows** et **redémarrer après l'arrêt inattendu d'un processus** sont
deux comportements distincts : un simple lancement à l'ouverture de session
ne démontre pas une récupération après arrêt du processus. Les services et
les tâches peuvent avoir des politiques de récupération distinctes, qui
doivent être évaluées séparément.

Sources Microsoft : [clés Run et RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys),
[Planificateur de tâches](https://learn.microsoft.com/en-us/windows/win32/taskschd/about-the-task-scheduler),
[services Windows](https://learn.microsoft.com/en-us/windows/win32/services/about-services)
et [Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns/).

## Programme témoin

[`implant/tests/persistence_demo.c`](../implant/tests/persistence_demo.c) est un
programme Windows qui écrit une ligne avec la date, l'heure et son identifiant
de processus dans `fsociety-persistence-demo.log`, dans le dossier temporaire
de l'utilisateur. Il affiche le chemin exact du fichier lorsqu'il est lancé
manuellement. Il se termine immédiatement après l'écriture. Il ne crée aucune
entrée de démarrage automatique.

Compilation sur Linux avec MinGW-w64 :

```sh
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Wpedantic -Werror \
    implant/tests/persistence_demo.c -o /tmp/fsociety-persistence-marker.exe
```

Le fichier `.exe` obtenu est destiné uniquement à la VM Windows du
laboratoire. Avant l'essai, ouvrir le code source et vérifier qu'il ne fait
que l'écriture décrite ci-dessus.

## Protocole de vérification dans la VM

1. Partir du snapshot propre du laboratoire et noter la date, l'heure, le
   compte utilisé et l'état initial des entrées de démarrage dans Autoruns.
2. Exécuter une fois le programme témoin manuellement. Vérifier qu'une ligne
   apparaît dans le fichier dont il affiche le chemin.
3. Configurer dans la VM un lancement visible du **programme témoin seulement**
   à l'ouverture de session, avec un mécanisme Windows autorisé pour le test.
   Noter le nom de l'entrée et son emplacement afin de pouvoir la retirer.
4. Redémarrer la VM et ouvrir la même session. Vérifier qu'une nouvelle ligne,
   avec une heure et un identifiant de processus différents, apparaît dans le
   fichier. Comparer aussi l'entrée observée dans Autoruns avant et après.
5. Si une politique de récupération après arrêt inattendu est étudiée, la
   tester séparément et noter explicitement ses résultats. La vérification
   après redémarrage de la VM ne suffit pas à prouver cette propriété.

Le résultat du redémarrage doit être relevé **sur la VM**. Une compilation
croisée réussie sur Linux ne prouve ni le lancement automatique ni le
comportement après redémarrage.

### Fiche de résultats

| Observation | Valeur à relever dans la VM |
| --- | --- |
| Snapshot initial et date du test | À compléter |
| Mécanisme et nom de l'entrée de démonstration | À compléter |
| Première ligne du journal, lancement manuel | À compléter |
| Ligne ajoutée après redémarrage | À compléter |
| Entrée visible dans Autoruns | À compléter |
| Résultat d'un éventuel test d'arrêt inattendu | À compléter ou « non testé » |
| État après nettoyage | À compléter |

## Traces observables et nettoyage

Un lancement automatique laisse une configuration visible dans l'outil Windows
correspondant et dans Autoruns. Le programme témoin laisse également un
exécutable copié dans la VM et son fichier journal temporaire. Ces traces
permettent de vérifier le test et d'identifier ce qui doit être retiré.

Après l'essai, supprimer l'entrée de démarrage créée pour le test, supprimer
l'exécutable témoin et son fichier journal, puis vérifier dans Autoruns que
l'entrée a disparu. Restaurer le snapshot propre pour retrouver l'état initial
de la VM. Noter dans la fiche de résultats que le nettoyage a été vérifié.

---

# Persistance de l'implant — hijack d'un service existant

Complément de l'étude ci-dessus : la persistance de **l'implant réel** ne crée
aucune nouvelle entrée de démarrage. Elle détourne un service Windows **déjà
présent** pour y loger la DLL (`modules/fivenine/fivenine.c`,
`fivenine_svc_install/uninstall`).

## Principe (ServiceDll hijack)

1. **Choix d'une victime** : énumération via `EnumServicesStatusExA` des
   services `svchost.exe` **arrêtés**, non désactivés, hors liste noire
   (services critiques/sécurité/antivirus), et possédant une valeur
   `Parameters\ServiceDll` dans le registre.
2. **Détournement** : la valeur `ServiceDll` du service est remplacée par
   `%LOCALAPPDATA%\Microsoft\Windows\WebCache\svchost.dll` (l'implant), et le
   type de démarrage passe en `AUTO_START`. Une action de reprise
   `RESTART/5000` (`ChangeServiceConfig2A`) est ajoutée.
3. **Résultat** : au boot (et au démarrage du service), `svchost.exe` charge
   la DLL dans un processus légitime, **en SYSTEM**, sans aucun nouveau
   processus. La DLL exporte `ServiceMain` (déclaration du service RUNNING +
   attente d'arrêt) pour que le SCM accepte le service : l'implant vit ainsi
   dans svchost, et le beacon est actif **avant l'ouverture de session**.

## Sauvegarde et restauration

- Avant modification, l'état d'origine (`ServiceDll` + type de valeur +
  `START_TYPE`) est sauvegardé dans une clé de registre discrète mimant le
  pattern `HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{GUID}`.
- `SVC_UNPERSIST` arrête le service, restaure `ServiceDll` et `START_TYPE`,
  remet les actions d'échec à `SC_ACTION_NONE`, puis supprime la sauvegarde.

## Contexte SYSTEM et configuration C2

svchost tourne en SYSTEM : `%APPDATA%` n'est pas celui de l'utilisateur.
L'adresse C2 est **embarquée au build** depuis `.env`
(`scripts/build_payload.sh`) : elle n'est pas dans les sources et la victime
n'a rien à configurer. L'implant peut aussi relire un `.env` ou `config.dat`
à côté de la DLL (WebCache), puis dans `%APPDATA%\Microsoft` pour surcharger
l'adresse sans recompiler. Le loader copie ces fichiers s'ils sont présents.

## Commandes opérateur

| Commande | Effet |
|---|---|
| `SVC_PERSIST` | Hijack du service, démarrage, sauvegarde de l'état d'origine. |
| `SVC_UNPERSIST` | Restauration complète du service. |
| `PERSIST` / `UNPERSIST` | Ancien mode tâche planifiée (conservé, logon utilisateur). |

## Protocole de test complet

Voir [`lab/persistence-demo/SERVICE_TEST_PROTOCOL.md`](../lab/persistence-demo/SERVICE_TEST_PROTOCOL.md) :
installation (T1), redémarrage du C2 (T2), arrêt brutal du processus hôte
(T3), reboot de la victime (T4), nettoyage (T5), point antivirus (T6).

Le test « redémarrage du C2 » est aussi automatisable sans VM :
`python3 scripts/c2_restart_test.py` (agent simulé reproduisant la boucle de
l'implant — validé 9/9).

## Variante `SVC_PERSIST_MIN` (faible bruit, expérimental)

`SVC_PERSIST` non modifié. `SVC_PERSIST_MIN` réduit bruit : admin/SYSTEM déjà présent (pas `runas`, pas `svc_status.txt`, pas `svchost.exe` copié pour cette commande, pas `schtasks`, pas `PERSIST`, pas backup, pas `RESTART`, pas `AUTO_START` change, pas `StartService`, pas `config.dat`, pas C2 registre), service svchost stopped + déjà `AUTO_START` + `ServiceDll`, **1 écriture `ServiceDll`**, `ServiceMain`, original en mémoire session. `SVC_UNPERSIST_MIN` restaure `ServiceDll`+type si mémoire, sinon snapshot/manuel ; il **ne stoppe pas** le service, donc l'instance en cours garde la DLL chargée jusqu'à l'arrêt/reboot, mais le prochain démarrage utilise l'original. Idempotent : pas de double hijack ; un service déjà détourné est ignoré. `TASK <id> SVC_PERSIST_MIN` / `TASK <id> SVC_UNPERSIST_MIN`. Le constat VM est automatisable avec [`scripts/persistence_vm_check.ps1`](../scripts/persistence_vm_check.ps1) (phases `Before` / `After` / `Cleanup`). `fsociety.exe` loader crée encore `WebCache\svchost.*` + injection. **ServiceDll + `AUTO_START` observables ; `Trojan:Win32/Bearfoos.A!ml` possible ; no detection non garanti ; Defender ON.**

