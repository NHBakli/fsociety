# CONTEXT — fsociety (reprendre le contexte, peu de tokens)

> Offensif **pédagogique**, **lab isolé + snapshot + admin + consent**, **aucune cible réelle**, **Defender/AV ON**, **rien n'est garanti**. Pas de tag. Pas de secrets. **Normes obligatoires : [`CODE_STANDARDS.md`](CODE_STANDARDS.md).** **Commentaires et docs d'ingénierie : anglais uniquement.**

## Composants réels
- `server/` C2 **C** Linux : `fsociety-server`, **HTTP** listeners **8080 agents** + **8081 opérateurs**, **no-auth**, XOR body **opt-in**, slots `MAX_CLIENTS=10`. Protocole **HTTP** : `POST /beacon` (body `<id>` → `NONE`/task/`RECONNECT`), `POST /result` (body `<id> <out>` → `OK`), `GET /list`, `POST /task` (body `<id> <cmd>` → `OK`/`UNKNOWN`/`ERROR`), `GET /result?id=<id>` → résultat/`NONE`, `POST /reconnect`. beacon **5s**, reconnect **30s**. Slots **réutilisés sur disconnect** + **purge** d'un agent sans beacon depuis **30 s**.
- `controller/` `fsociety-controller` — **GTK3 GUI** (`src/ui.c`, needs `libgtk-3-dev`), client **HTTP** sur `127.0.0.1:8081`. Sending a task **auto-follows** its result (background poll → display when ready, `[no output]` when empty), no manual `RESULT`. Host/port via env (`CONTROLLER_HOST`/`C2_HOST`/`CONTROLLER_PORT`, loopback default), **no hard-coded IP**. `src/client.c` builds with strict flags, the GTK unit with relaxed flags; the old CLI `src/main.c` is no longer built.
- **XOR traffic** (opt-in): shared key `FS_TRAFFIC_KEY` in `.env` — read at build (implant, XOR-obfuscated `0x5A`) and at runtime (server + controller read `.env`, env var as fallback). Encrypts the **HTTP body** on both channels (**agent 8080** and **operator 8081**). Empty key = plaintext. No hard-coded key.
- `implant/` Windows `main.c`, DLL `BUILD_DLL`, `DllMain`+**`ServiceMain`**, `payload_main`, `_popen`, **client WinHTTP** (polling `POST /beacon`/`POST /result`), config **`.env`/`config.dat`** (dossier DLL puis `%APPDATA%`, le loader copie dans WebCache), agent `agent-PID`. 
- `loader/` squelette **cassé** ; vrai loader `implant/src/main.c`. `common/`, `c2/`, `build/` vides. `implant/Makefile` **déprécié no-op**. 
- `fivenine` persistance ; `keylog`, `config`, `injection`, `whiterose` (syscalls directs Phase 1) ; `mrrobot/elliot/privsec/darkarmy/...` vides. `LICENSE` vide.

## Loader `fsociety.exe`
- `fsociety.exe`+`fsociety.enc` même dossier, **admin lab**, `.\fsociety.exe`. Un lancement admin produit **2 agents** : l'agent **persisté** (svchost `ServiceDll`, **SYSTEM session 0**) + l'agent **injecté** (navigateur `msedge`/`chrome`, **user session 1**).
- `fsociety.enc` = **XOR `0x5A` `fsociety.dll`**, `encrypt.py`. 
- **Fileless** : déchiffre la DLL **en mémoire**, puis **injection réfléchie** (`reflective_stub.c` PIC + `gen_reflective_stub.py` + `injection_reflective`) vers un **process réseau sélectionné** (`injection_target_select` : blacklist critique + liste préférée `msedge`/`chrome`/`firefox`/… + probe + fallback) — **aucune DLL écrite sur disque**. `DllMain` est exporté et appelé directement (contourne le CRT MinGW qui saute `DllMain` quand `__proc_attached == 0`). `hide_console`.
- C2 **embarqué au build** depuis **`.env`** (`scripts/build_payload.sh`, non déployé) ; surcharge runtime possible via `.env`/`config.dat` ; **aucune IP dans les sources** ; C2 **clair**. L'IP C2 est **XOR-obfusquée** (`FS_C2_HOST_ENC`, décodée au runtime) — plus d'IP en clair dans le binaire.
- Historique : Defender a flaggé `WebCache\svchost.exe` `Trojan:Win32/Bearfoos.A!ml` (ancien flux LoadLibrary).

## Persistance
- **`SVC_PERSIST`/`SVC_UNPERSIST`** hijack `ServiceDll`, svchost stopped, blocklist, `AUTO_START`, `RESTART/5000`, `StartService`, `ServiceMain`, backup `HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{8A69D345-...}`, `--svc-persist/unpersist` (loader élevé), `config`, SYSTEM avant logon. `SVC_UNPERSIST` restaure `ServiceDll` + type registre + `START_TYPE` **avant** d'arrêter le service (le `RESULT` peut être coupé si l'agent est dans ce service) ; sauvegarde conservée si la restauration échoue.
- **Fileless-compatible (#6)** : le loader **stage** le helper (`WebCache\svchost.exe`) + le payload chiffré (`WebCache\svchost.enc`) sans écrire la DLL ; le hijack `ServiceDll` est fait **directement par le loader élevé** (`fs_loader_write_dll` + `fivenine_svc_install`). **#9 résolu** : le chemin `runas`/UAC depuis l'agent injecté (qui bloquait sans retour) est retiré ; `SVC_PERSIST`/`SVC_UNPERSIST` renvoient un message clair au lieu de bloquer.
- **Permissions corrigées** (le `-4`/`-5` d'avant) : `SeBackupPrivilege`/`SeRestorePrivilege`/`SeTakeOwnershipPrivilege` activées + ouverture `REG_OPTION_BACKUP_RESTORE` (contourne la DACL TrustedInstaller) + écriture directe de la valeur `Start` dans le registre (au lieu de `ChangeServiceConfigA` refusé par la DACL du service) + `set_failure_restart` **best-effort**. **Validé en VM** : `svc=AppMgmt hijacked`, service `RUNNING`, agent svchost SYSTEM, survit au reboot (T4) et au redémarrage du C2 (T2).
- `KEYLOG` **non-bloquant** (start/poll/stop) : `KEYLOG` démarre la capture ou vide le buffer, `KEYLOGSTOP` arrête et renvoie tout. Hook `WH_KEYBOARD_LL` sur un **thread dédié** (boucle `GetMessage`, démontage `PostThreadMessage(WM_QUIT)`), mapping **`ToUnicodeEx` + `GetKeyboardLayout`** (shift/accents), **contexte fenêtre** `[HH:MM:SS] Window: titre [proc.exe]`, APIs résolues hors IAT ; si l'agent est en session interactive (injecté msedge/chrome) il capture, sinon (SYSTEM/session 0) message clair — pas d'injection cross-session (#29, car détectée `DefenseEvasion.A!ml`). Commandes XOR `0x42`.
- **Reconnexion robuste** : agents retry C2 **30 s** + `BEACON`, re-register, `agent-<PID>`, `MAX_CLIENTS=10`, pending `TASK`/`RESULT` non effacés sur disconnect ; controller `controller_connect_retry` serveur, pas de retry commande silencieux ; opérateur `RECONNECT_ALL`, serveur→agent `RECONNECT`, agent `RESULT`. `LIST` connectés. **Serveur→agent impossible pour agents non connectés** ; pas `RESULT` durable au-delà mémoire. `RECONNECT_ALL`.
- `whiterose` **Phase 1 (syscalls directs → indirects)** : `wr_xor_copy`, `wr_xor_match`, `wr_decode_string`, `wr_resolve` + `wr_syscall.{c,h}` (résolution SSN `wr_sys_ssn_from_stub`/`wr_sys_resolve_ssn`/`wr_sys_resolve_gadget`) + stubs asm `wr_sys_dispatch` (6 args) et `wr_sys_create_thread` (NtCreateThreadEx 11 args) dans `wr_syscall_stub.S`. `injection.c` remplace `VirtualAllocEx`/`WriteProcessMemory`/`VirtualProtectEx`/`CreateRemoteThread` par `NtAllocateVirtualMemory`/`NtWriteVirtualMemory`/`NtProtectVirtualMemory`/`NtCreateThreadEx`, avec **fallback kernel32** (env `FS_DISABLE_SYSCALLS`). Noms `Nt*` obfusqués XOR. **Syscalls indirects** (Phase 5) : le stub ne contient plus l'opcode `syscall` (`0F 05`) — il saute/`call` vers un gadget `syscall; ret` trouvé dans `ntdll` (`wr_sys_resolve_gadget`). **Validé en VM** (injection + agent). **Reste** : unhooking ntdll, anti-VM/debug, entropie, persistance moins surveillée — voir `docs/whiterose-plan.md`. **Pas AMSI/Defender bypass, no detection non garanti.**

## Build
```bash
make -C server; make -C controller
cp .env.example .env        # une fois ; C2_HOST = IP de l'hôte
./scripts/build_payload.sh  # lit .env, embarque -DFS_C2_HOST/-DFS_C2_PORT,
                            # génère le stub réfléchi (gen_reflective_stub.py),
                            # build DLL + EXE + fsociety.enc
```
Manuel équivalent : `x86_64-w64-mingw32-gcc ... -DFS_C2_HOST='"IP"' -DFS_C2_PORT=4444 ...` (DLL avec `-DBUILD_DLL`, EXE avec `-mwindows`), puis `python3 encrypt.py`. **Aucune IP dans les sources** ; `.env` reste sur la machine de build (non déployé). Runtime : `.env`/`config.dat` à côté de la DLL ou `%APPDATA%` peut surcharger. Artefacts **non commités** ; root `fsociety.*` rebuildés localement ; servi par `python3 -m http.server 8000`. C2 `server/fsociety-server`.

## Normes de code
- [`docs/CODE_STANDARDS.md`](CODE_STANDARDS.md) : normes obligatoires (C17, flags stricts, nommage, Doxygen, sécurité mémoire).
- [`AGENTS.md`](../AGENTS.md) : règles pour tout agent qui modifie le dépôt.
- `make check` : formatage si `clang-format` est présent, fonctions interdites, analyse statique si `cppcheck` est présent, compilation MinGW stricte, tests XOR.

## Tests / docs
- `make test` = porte hôte (sans VM) : XOR, logique pure `fivenine` (`test_fivenine_logic.c`), **install/uninstall de bout en bout contre un faux backend SCM/registre** (`test_fivenine.c` + `fivenine_os_fake.c`), puis `c2_restart_test.py` **9/9** (agent `scripts/sim_agent.py`). `fivenine` est séparé en `fivenine.c` (cœur portable) + `fivenine_os_win.c` (Win32) + `fivenine_os_fake.c` (hôte).
- `scripts/persistence_vm_test.py` : driver C2 (round-trip `whoami`, option `--persist` = détection de l'agent SYSTEM persisté, `--reboot`). `scripts/persistence_vm_check.ps1` : constat VM `Detect/Before/After/Cleanup` (registre, SCM, WebCache, Defender), rapport JSON.
- `implant/tests/test_wr_syscall.c` (hôte, résolution SSN) + `test_wr_syscall_win.c` (VM, résolution SSN + invocation syscalls vs ntdll natif) : validation de la Phase 1 whiterose.
- `lab/persistence-demo/SERVICE_TEST_PROTOCOL.md` **T1-T6**, T6 Defender ON honnête. `implant/tests/persistence_demo.c`.
- `docs/persistence-lab.md`, `docs/action_plan.md`, `docs/injection.md`, `docs/how to escape EDR.md`, `docs/cover ur traces.md`, `docs/virology-project.txt`, `docs/TODO.md` (fait : revert #0, fileless #1, ciblage #7, persistance fileless #6, finitions #8 ; en cours : élévation #9).
- **Issue #4** persistence **validée T1-T4 VM** (hijack `AppMgmt`, reboot, redémarrage C2) ; **PR #18** ; **T6 Defender ON** reste à mesurer (`Start-MpScan`) ; script VM prêt (`persistence_vm_check.ps1`) ; pas `no detection`.

## Opérateur
```text
make -C controller && ./controller/fsociety-controller   # GTK3 GUI
# Refresh agents -> click an agent -> type a command -> SEND -> result appears
```
PowerShell VM (admin) : `.\fsociety.exe` → persist + injection.
Cleanup : `.\fsociety.exe --svc-unpersist` (admin), puis snapshot, `sc`, registre, `config.dat`, `WebCache\svchost.*`, quarantaine.
