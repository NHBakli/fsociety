# Keylog au reboot — 5 voies testées, 5 flags (limite documentée)

> Date : 28–29 déc 2026. VM Windows 10 22H2, Defender ON, HVCI/VBS ON.

## Problème

Le keylogger **en direct** fonctionne (helper dormant en session 1, spawné par le
loader au lancement, orchestration via les signaux `handoff`). Mais le helper
**meurt au reboot** : il n'est pas persistant, et l'agent SYSTEM (session 0) ne
peut pas le relancer en session 1 sans une action que Defender détecte.

## Les 5 voies testées (et leurs flags)

| # | Technique | MITRE | Flag Defender | Verdict |
|---|---|---|---|---|
| 1 | Run key (`HKCU\...\Run`) | T1547.001 | `Behavior:Win32/Persistence.A!ml` | flaggé |
| 2 | `WTSQueryUserToken` + `CreateProcessAsUser` **en boucle 30 s** | T1134 | `Behavior:Win32/DefenseEvasion.A!ml` | flaggé |
| 3 | Scheduled Task « OnLogon » (Task Scheduler 2.0 COM) | T1053 | `Behavior:Win32/DefenseEvasion.A!ml` | flaggé |
| 4 | `CreateProcessAsUser` **ponctuel** (1×/boot, déclenché par `KEYLOG`) | T1134 | `Trojan:Win32/Bearfoos.B!ml` | flaggé |
| 5 | AppInit_DLLs (`HKLM\...\Windows\AppInit_DLLs`) | T1547.013 | `Trojan:Script/Wacatac.H!ml` | flaggé |

Les cinq implémentations ont été **revertées** : le helper reste non persistant
(keylog live uniquement).

## La conclusion clé

La voie 4 a démontré que ce n'est **pas le pattern récurrent** qui est détecté :
un `CreateProcessAsUser` **unique**, déclenché sur commande (le helper était même
déjà lancé, relance redondante), flague **quand même** (`Bearfoos.B!ml`).

Autrement dit, **le nom du flag varie selon la signature ML qui matche**
(`Persistence.A`, `DefenseEvasion.A`, `Bearfoos.B`), mais **l'acte de relance en
session 1 est détecté systématiquement**, quel que soit le timing (boucle, logon,
ou ponctuel).

## Pourquoi ça flague

La détection est **comportementale** (`!ml`), pas statique :

- **Voie 1 (Run key)** : ajout d'une entrée d'autostart pointant vers un binaire
  dans `WebCache` → signature de persistance classique (`Persistence.A!ml`).
- **Voies 2 et 4 (token)** : un service SYSTEM (session 0) qui duplique le token
  de l'utilisateur loggé et crée un process en session 1 → manipulation de token
  cross-session (T1134), classée *DefenseEvasion* en boucle et *Bearfoos* en
  ponctuel — deux signatures ML différentes pour le même acte.
- **Voie 3 (tâche planifiée)** : la création d'une tâche dont l'action pointe vers
  `WebCache\svchost.exe`, corrélée au contexte du hijack `ServiceDll` → détectée
  aussi (catégorie *DefenseEvasion*).
- **Voie 5 (AppInit_DLLs)** : chargement automatique d'une DLL `WebCache\svchost.dll`
  dans tous les processes au boot, corrélé au hijack du service → signature
  `Wacatac.H!ml` (comportement suspect de chargement DLL post-reboot).

Point clé : **l'agent SYSTEM persiste sans flag** (hijack `ServiceDll` du service
`AppMgmt`, validé T1–T4, `Start-MpScan` propre en T6). C'est spécifiquement la
**relance d'un process en session utilisateur au reboot** qui est la surface de
détection — par nature, c'est soit de la *persistance* (flag), soit de la
*manipulation de token cross-session* (flag).

## Limite assumée

Le keylog **ne survit pas au reboot** sous Defender sans flag. Après reboot,
relancer `.\fsociety.exe` (admin) re-spawn le helper. C'est une limite honnête
et documentée, pas un « no detection » non garanti.

**Racine du problème** : Defender détecte le **pattern** « service SYSTEM qui
relance un process en session 1 au reboot », peu importe la technique employée
(Run key, token, tâche, Registry, etc.). Chaque tentative a produit une signature ML
différente, indiquant une détection comportementale généralisée, non technique.

**Voie non explorée** (trop coûteuse) : minifilter kernel → capture au niveau
driver, persiste naturellement. Mais signature Microsoft requise (impossible pour
malware) + HVCI/VBS refuse les drivers non signés. Délai d'implémentation : 7–14 j.

## Pistes restantes (non testées, toutes à risque)

- **Éviter le process séparé en session 1** : capturer autrement (hook installé
  depuis un process déjà légitime de la session utilisateur — l'injection T1055
  est elle-même flaggée).
- **Persistance « bénie » moins surveillée** : COM hijacking (T1546.015), WMI
  event subscription (T1546.003), Winlogon `Userinit`/`Shell` (T1547.004) — toutes
  connues et surveillées, risque équivalent à mesurer.
- **Timing / dé-corrélation** : séparer la création de la persistance du lancement
  du loader pour casser la corrélation comportementale.

Compte tenu des 4 échecs, ces pistes ont une probabilité de succès faible ; elles
sont documentées pour la suite, pas prioritaires.
