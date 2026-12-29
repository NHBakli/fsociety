# TODO — fsociety (étapes restantes)

> État au 22 déc 2026. Reprendre ici. Chaque entrée référence un ticket, au
> format `/* TODO(#N): ... */` dans le code.

## Fait (récapitulatif)
- **Étape 0** — revert de l'import-hiding : imports statiques + obfuscation
  des strings XOR (le résolveur PEB dynamique était contre-productif : il a
  cassé la connexion et déclenché le ML statique).
- **Étape 1** — fileless : injection réfléchie (`reflective_stub.c`,
  `gen_reflective_stub.py`, `injection_reflective`). La DLL est mappée en
  mémoire, jamais écrite sur disque. Validé sous Wine (l'agent envoie
  `BEACON agent-<pid>`).
- **Étape 2 (#7)** — ciblage intelligent : `injection_target_select()` dans
  `injection.c` (blacklist critique + liste préférée réseau `msedge`/`chrome`/
  `firefox`/`Teams`/… + probe `VirtualAllocEx` + fallback non-critique),
  branché dans `fs_loader_run`. Validé sous Wine (choisit `msedge.exe`).
  L'ancienne injection `LoadLibrary` (`injection_into_process`,
  `injection_find_pid_by_name`) a été retirée (code mort).
- **Étape 3 (#6)** — persistance fileless-compatible : le loader **stage** le
  helper (`WebCache\svchost.exe`) + le payload chiffré (`WebCache\svchost.enc`)
  sans écrire la DLL ; l'agent réfléchissant reconstruit les chemins cachés via
  `fs_agent_hidden_paths()` (LOCALAPPDATA) ; le helper élevé ré-écrit la DLL
  (`fs_loader_write_dll`) puis hijack (`fivenine_svc_install`). Validé sous
  Wine (agent connecte, `svchost.exe`+`svchost.enc` stagés, pas de
  `svchost.dll`). Le hijack ServiceDll réel reste à valider sur la VM.
- **Étape 4 (#8)** — finitions d'évasion :
  - stub réfléchi **RW → per-section permissions** (plus de `RWX` persistant) ;
  - **IP C2 obfusquée** (XOR `0x5A` au build via `FS_C2_HOST_ENC`, décodée au
    runtime) ;
  - **noms de process cibles obfusqués** (liste NUL-séparée XOR, décodée au
    runtime).
  Validé sous Wine (l'agent connecte via le host décodé) + `strings` (plus
  d'IP C2 ni de noms de process en clair).
- **Étape 5 (#9)** — persistance **déclenchée par le loader élevé** :
  `fs_loader_run` écrit la DLL puis appelle `fivenine_svc_install` quand le
  loader tourne en admin. Le chemin `runas`/UAC depuis l'agent injecté
  (bloquant, sans retour) est retiré ; `SVC_PERSIST`/`SVC_UNPERSIST` renvoient
  un message clair au lieu de bloquer. **Validé en VM.**
- **Étape 6 (permissions persistance)** — `SeBackupPrivilege`/`SeRestorePrivilege`/
  `SeTakeOwnershipPrivilege` activées + ouverture `REG_OPTION_BACKUP_RESTORE`
  (contourne la DACL TrustedInstaller) + écriture directe de `Start` (au lieu de
  `ChangeServiceConfigA`) + `set_failure_restart` best-effort. Corrige les
  `-4`/`-5`. **Validé en VM** : `svc=AppMgmt hijacked`, `RUNNING`, agent svchost
  SYSTEM, survit au reboot (T4) et au redémarrage C2 (T2).
- **Étape 7 (whiterose Phase 1)** — syscalls directs dans `injection.c` :
  résolution SSN (`wr_sys_ssn_from_stub`/`wr_sys_resolve_ssn`), stubs asm
  `wr_sys_dispatch` (6 args) + `wr_sys_create_thread` (NtCreateThreadEx 11 args),
  alloc/write/protect/thread → `Nt*` avec fallback kernel32 (`FS_DISABLE_SYSCALLS`).
  **Validé en VM** (injection + agent) + `make check` vert. Plan : `docs/whiterose-plan.md`.
- **Étape 8 (server)** — slots **réutilisés sur disconnect** + **purge 30 s sans
  beacon** (socket « à moitié ouvert »). Corrige les agents fantômes et le blocage
  de `MAX_CLIENTS`.
- **Étape 9 (whiterose Phase 5 — obfuscation statique)** — réduction du signal
  statique (`Bearfoos.B!ml`/`Wacapew.C!ml`) :
  - strings sensibles XOR `0x5A` (privilèges, `LocalSystem`, **blocklist des
    services critiques**, noms d'API advapi32/user32, patterns credscan,
    messages `hijack`/`restore`, `fsocietySvc`, C2 host) ;
  - **IAT vidée** des API de persistance/élévation/keylog/injection
    (résolution `GetProcAddress`, `USER32` totalement absent de l'IAT) ;
  - **syscall indirect** : plus d'opcode `0F 05` — les stubs `wr_sys_dispatch`/
    `wr_sys_create_thread` `jmp`/`call` un gadget `syscall; ret` résolu dans
    `ntdll` (`wr_sys_resolve_gadget`), avec fallback kernel32.
  `make check` vert ; `0F 05` absent de `.text`. **Validé en VM** (persistance +
  agent OK, plus de flag statique constaté).
- **Controller GTK3 (PR #23)** — GTK3 operator GUI (`controller/src/ui.c`):
  agent selection, send a task with **automatic result follow-up** (background
  `RESULT` poll, no manual `RESULT`), `[no output]` placeholder for empty
  results, UTF-8 sanitization of Windows output. The old CLI `main.c` is no
  longer built. Host/port from env, no hard-coded IP.
- **XOR traffic encryption (#26)** — C2 traffic (both channels) XOR-encrypted
  with a shared key `FS_TRAFFIC_KEY` (`.env` at build → implant, obfuscated
  `0x5A`; `FS_TRAFFIC_KEY` env var at runtime → server + controller). Opt-in:
  empty key = plaintext. Removed the hard-coded `"fsociety"` key.
  `sim_agent.py` + `c2_restart_test.py` support the key.
- **HTTP transport (#30)** — C2 traffic moved from raw TCP to **HTTP**: the
  server exposes **HTTP 8080 (agents)** + **8081 (operators)** with a minimal
  hand-rolled parser (`common/http.c`); the implant uses **WinHTTP** polling
  (`POST /beacon`, `POST /result`); the controller is an HTTP client. XOR now
  encrypts the **HTTP body**. `sim_agent.py` + `c2_restart_test.py` updated.
- **Keylog via helper user dormant (envoi direct)** — le keylog ne passe plus par
  l'injection (flag `DefenseEvasion.A!ml`/T1055) ni par le spawn cross-session
  (`Wacatac.H`/T1134) : le loader lance un **helper user dormant** en même
  session (`CreateProcess` normal, `WebCache\svchost.exe --keylog`). L'agent
  SYSTEM l'orchestre via les signaux `handoff` (`start.sig`/`stop.sig`/`die.sig`) ;
  le helper **poste ses frappes directement** au C2 (id agent déterministe
  `agent-<hash>` partagé, `result.dat` = backup local seulement). Buffer
  **backspace-aware**, flush sur **Entrée** + filet 30 s. `KEYLOGDIE`
  auto-supprime le helper (`MOVEFILE_DELAY_UNTIL_REBOOT`). Plafond 15 min.
  **Validé en VM** (capture + envoi OK). **Corrigé** : la table de commandes
  utilisait `sizeof(CMD) - 1` (un octet de trop) → les commandes spéciales
  tombaient dans le shell fallback (`[no output]`). **Limite** : serveur = 1
  résultat par agent → file de résultats (vision live) à faire. `make check` vert.
  `injection.c` reste compilé mais n'est plus appelé (à retirer du build pour
  réduire le signal statique — suivre `Wacatac`).
- **File de résultats (vision live)** — le serveur garde une **file FIFO** de
  résultats par agent (`RESULT_QUEUE_MAX=16`) au lieu d'un slot unique ;
  `handle_result` **ajoute**, `controller_build_result` **dépile** (FIFO). Le
  controller **streame** : `KEYLOG` poll en boucle et affiche chaque lot dès
  qu'il arrive (mode `stream` dans `poll_worker`), plus d'écrasement du lot
  précédent. `make check` + `c2_restart_test.py` 9/9 verts.
- **Persistance du helper (testée → retirée)** — tentative de persister le helper
  en session 1 via le **Run key** (`HKCU\...\Run`) pour survivre au reboot :
  flaggé **`Behavior:Win32/Persistence.A!ml`**. Revert. Le helper reste
  **non persistant** (à relancer via `.\fsociety.exe` après reboot). Constat :
  le keylog lui-même ne flague pas, mais **toute persistance de session user
  flague** — à documenter comme limitation ou à réattaquer autrement.
- **Relance du helper au reboot — 4 voies flaggées** — tentative de faire survivre
  le keylog au reboot, **4 techniques testées, 4 flags** : (1) Run key
  (`HKCU\...\Run`) → `Behavior:Win32/Persistence.A!ml` ; (2) `WTSQueryUserToken`
  + `CreateProcessAsUser` (T1134) **en boucle 30 s** → `Behavior:Win32/DefenseEvasion.A!ml` ;
  (3) Scheduled Task « OnLogon » (T1053, module `schedtask/` retiré) →
  `Behavior:Win32/DefenseEvasion.A!ml` ; (4) `CreateProcessAsUser` **ponctuel
  (1×/boot, sur `KEYLOG`)** → `Trojan:Win32/Bearfoos.B!ml`. Les 4 ont été
  **revertées**. **Conclusion** : l'agent SYSTEM (hijack `ServiceDll`) persiste
  **sans flag**, mais **l'acte T1134 de relance en session 1 est flaggé quel que
  soit le timing** (boucle, logon, ou ponctuel) — le nom du flag varie selon la
  signature ML qui matche, la détection est systématique. Le helper reste
  **non persistant** (keylog live only). Détail : `docs/keylog-reboot.md`.

## Reste à faire / en cours

### #9 — Résolu : persistance déclenchée par le loader élevé
Le hijack `ServiceDll` est fait **directement par le loader élevé**, plus par
`runas`. Permissions corrigées, **validé en VM (T1–T4)**.

### whiterose — phases restantes (2, 3, 4, 6)
Voir `docs/whiterose-plan.md` : unhooking ntdll (2), injection alternative APC
(3), anti-VM/debug (4), persistance moins surveillée (6). La Phase 1 (syscalls)
et la Phase 5 (obfuscation statique) sont faites.

### T6 — point antivirus (honnête)
`Start-MpScan` + `Get-MpThreatDetection` : **fait** — après la Phase 5, le
`QuickScan` ne détecte rien et `Get-MpThreatDetection` est vide (plus de flag
statique). Détail et limites : `docs/t6-antivirus.md`. Le re-upload VirusTotal
comparatif reste optionnel. Pas de `no detection` garanti.

### #29 — Résolu : KEYLOG non-bloquant (start/poll/stop)
Le hook `WH_KEYBOARD_LL` ne capturait rien en injection réfléchie : le hook est
délivré **au thread qui l'installe**, donc l'ancienne boucle `PeekMessage`/`Sleep`
sur le thread beacon ne recevait jamais les notifications. Le keylog Windows est
refait en mode **non-bloquant** (approche d'un C2 de référence adaptée en C17) :
- `KEYLOG` démarre la capture (thread dédié + boucle `GetMessage`) ou **vide le
  buffer** si déjà actif ; `KEYLOGSTOP` arrête et renvoie tout.
- Mapping **`ToUnicodeEx` + `GetKeyboardLayout`** (shift, accents, dead keys) +
  table fallback (F1–F12, flèches, symboles, OEM, pavé numérique), filtre des
  modificateurs seuls.
- **Contexte fenêtre** : `[HH:MM:SS] Window: titre [proc.exe]` à chaque
  changement de fenêtre (titre + nom de process via `QueryFullProcessImageNameA`).
- Buffer borné + mutex (exception §11) ; APIs résolues hors IAT.
- Détection de session (`ProcessIdToSessionId` + `WTSGetActiveConsoleSessionId`,
  toutes deux dans **kernel32**) : l'agent SYSTEM (session 0) renvoie un message
  clair au lieu d'un `RESULT` vide.
L'approche « injection cross-session » reste **abandonnée** (flaggée
`Behavior:Win32/DefenseEvasion.A!ml`, T1055). `make check` vert. **Validé en VM** :
au lancement en admin, deux agents remontent (svchost **SYSTEM session 0** +
navigateur **user session 1**) ; la détection de session distingue l'agent
interactif (capture) de l'agent SYSTEM (message clair). Le flag
`DefenseEvasion.A!ml` observé au lancement est **comportemental** (injection
T1055), non déterministe et sans lien avec le keylog.

### #28 — Automated lab tests with Ansible + Chocolatey
Replace manual VM setup/testing with Ansible (WinRM) + Chocolatey provisioning,
and wire the host-side test scripts into a playbook (issue #28).

### Charger le log de debug du loader (temporaire)
`implant/src/main.c` (`fs_debug_log`) écrit `fs_loader_debug.log` dans le
dossier courant pour diagnostiquer le loader en VM. À **supprimer à la fin du
projet** : inutile une fois le loader stabilisé.

## Vérification (faite sur la VM)
- ✅ Redéployer `fsociety.exe` + `fsociety.enc`, lancer `.\fsociety.exe` **en
  admin**, agent dans `LIST`.
- ✅ `svc_status.txt` = `0 svc=AppMgmt hijacked` ; service `RUNNING` (svchost).
- ✅ Reboot → l'agent svchost re-beaconne avant le logon (T4).
- ✅ Redémarrage du C2 → l'agent se réenregistre (T2).
- ✅ Après obfuscation Phase 5 : plus de flag statique constaté (à confirmer
  formellement par T6).
- ✅ `.\fsociety.exe --svc-unpersist` (admin) → restauration complète (T5).
- ✅ `Start-MpScan` (QuickScan) + `Get-MpThreatDetection` → aucune détection
  après Phase 5 (`docs/t6-antivirus.md`). Re-upload VirusTotal : optionnel.
- ✅ KEYLOG non-bloquant (`KEYLOG` démarre/vide, `KEYLOGSTOP` arrête) : 2 agents
  au lancement (svchost **SYSTEM session 0** + navigateur **user session 1**) ;
  l'agent interactif capture, l'agent SYSTEM renvoie le message clair.

## Rappels
- `make check` avant de déclarer une tâche terminée (voir `AGENTS.md`).
- Commentaires/docs : anglais uniquement. Normes : `docs/CODE_STANDARDS.md`.
