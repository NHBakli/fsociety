# CONTEXT — fsociety (reprendre le contexte, peu de tokens)

> Offensif **pédagogique**, **lab isolé + snapshot + admin + consent**, **aucune cible réelle**, **Defender/AV ON**, **rien n'est garanti**. Pas de tag. Pas de secrets. **Normes obligatoires : [`CODE_STANDARDS.md`](CODE_STANDARDS.md).** **Commentaires et docs d'ingénierie : anglais uniquement.**

## Composants réels
- `server/` C2 **C** Linux : `fsociety-server`, **4444 agents** + **5555 opérateurs**, **clair/no-auth**, slots `MAX_CLIENTS=10`. Protocole `BEACON id`, `RESULT id out`, `NONE`, `TASK id cmd`, `LIST`, `RESULT id`, `OK/ERROR/UNKNOWN`. beacon **5s**, reconnect **30s**.
- `controller/` `fsociety-controller`, `127.0.0.1:5555`, **1 connexion/commande**, `LIST/TASK/RESULT/exit`. C2 configuré via **`.env`** (`C2_HOST`/`C2_PORT`), **aucune IP en dur**.
- `implant/` Windows `main.c`, DLL `BUILD_DLL`, `DllMain`+**`ServiceMain`**, `payload_main`, `_popen`, config **`.env`/`config.dat`** (dossier DLL puis `%APPDATA%`, le loader copie dans WebCache), agent `agent-PID`. 
- `loader/` squelette **cassé** ; vrai loader `implant/src/main.c`. `common/`, `c2/`, `build/` vides. `implant/Makefile` **déprécié no-op**. 
- `fivenine` persistance ; `keylog`, `config`, `injection`, `whiterose` **minimal** ; `mrrobot/elliot/privsec/darkarmy/...` vides. `LICENSE` vide.

## Loader `fsociety.exe`
- `fsociety.exe`+`fsociety.enc` même dossier, **admin lab**, `.\fsociety.exe`.
- `fsociety.enc` = **XOR `0x5A` `fsociety.dll`**, `encrypt.py`. 
- crée `%LOCALAPPDATA%\Microsoft\Windows\WebCache\svchost.exe` (**copie `fsociety.exe` non signée**) + `svchost.dll`, lance cache, **`CreateRemoteThread`+`LoadLibraryA` -> `explorer.exe`**, **auto-suppression `fsociety.exe`+`.enc`**, `hide_console`. 
- C2 **embarqué au build** depuis **`.env`** (`scripts/build_payload.sh`, non déployé) ; surcharge runtime possible via `.env`/`config.dat` ; **aucune IP dans les sources** ; C2 **clair**. 
- Defender a flaggé `WebCache\svchost.exe` `Trojan:Win32/Bearfoos.A!ml`; `SVC_PERSIST_MIN` ne supprime pas ça.

## Persistance
- **`PERSIST`/`UNPERSIST`** `schtasks MicrosoftEdgeUpdateTaskMachineCore` onlogon + `WebCache\svchost.exe`, `config`. 
- **`SVC_PERSIST`/`SVC_UNPERSIST`** hijack `ServiceDll`, svchost stopped, blocklist, `AUTO_START`, `RESTART/5000`, `StartService`, `ServiceMain`, backup `HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{8A69D345-...}`, `runas`, `--svc-persist/unpersist`, `svc_status.txt`, `config`, SYSTEM avant logon. `SVC_UNPERSIST` restaure `ServiceDll` + type registre + `START_TYPE` **avant** d'arrêter le service (le `RESULT` peut être coupé si l'agent est dans ce service) ; sauvegarde conservée si la restauration échoue.
- **`SVC_PERSIST_MIN`/`SVC_UNPERSIST_MIN`** *(nouveau, `SVC_PERSIST` intact)* : **admin/SYSTEM déjà présent**, pas `runas`, pas `svchost.exe`, pas `schtasks`, pas `PERSIST`, pas backup, pas `RESTART`, pas `StartService`, pas `AUTO_START` change, pas `config C2`, service svchost stopped + **déjà `AUTO_START`** + `ServiceDll`, **1 écriture `ServiceDll`**, `REG_EXPAND_SZ`, `ServiceMain`, **original mémoire session**. `SVC_UNPERSIST_MIN` restaure `ServiceDll`+type si mémoire, sinon snapshot/manuel. Idempotent : un second `SVC_PERSIST_MIN` ne réécrit pas l'original ; les services pointant déjà vers `WebCache\svchost.dll` sont ignorés (pas de double hijack). **Obs. + détecté possible, no detection non garanti.**
- `KEYLOG` 10s. Commandes XOR `0x42` (y compris `SVC_PERSIST_MIN`/`SVC_UNPERSIST_MIN`).
- `whiterose` **minimal** `wr_xor_copy`, `wr_xor_match`, `wr_resolve`; **pas AMSI/unhooking/syscalls/Defender bypass**; `docs/how to escape EDR.md` pistes. 

## Build
```bash
make -C server; make -C controller
cp .env.example .env        # une fois ; C2_HOST = IP de l'hôte
./scripts/build_payload.sh  # lit .env, embarque -DFS_C2_HOST/-DFS_C2_PORT,
                            # build DLL + EXE + fsociety.enc
```
Manuel équivalent : `x86_64-w64-mingw32-gcc ... -DFS_C2_HOST='"IP"' -DFS_C2_PORT=4444 ...` (DLL avec `-DBUILD_DLL`, EXE avec `-mwindows`), puis `python3 encrypt.py`. **Aucune IP dans les sources** ; `.env` reste sur la machine de build (non déployé). Runtime : `.env`/`config.dat` à côté de la DLL ou `%APPDATA%` peut surcharger. Artefacts **non commités** ; root `fsociety.*` rebuildés localement ; servi par `python3 -m http.server 8000`. C2 `server/fsociety-server`.

## Normes de code
- [`docs/CODE_STANDARDS.md`](CODE_STANDARDS.md) : normes obligatoires (C17, flags stricts, nommage, Doxygen, sécurité mémoire).
- [`AGENTS.md`](../AGENTS.md) : règles pour tout agent qui modifie le dépôt.
- `make check` : formatage si `clang-format` est présent, fonctions interdites, analyse statique si `cppcheck` est présent, compilation MinGW stricte, tests XOR.

## Tests / docs
- `python3 scripts/c2_restart_test.py` **9/9**, `scripts/sim_agent.py`. 
- `scripts/persistence_vm_check.ps1` : constat VM `Detect/Before/After/Cleanup` (registre, SCM, WebCache, Defender), rapport JSON.
- `lab/persistence-demo/SERVICE_TEST_PROTOCOL.md` **T1-T6**, `SVC_PERSIST_MIN`, T6 Defender ON honnête. `implant/tests/persistence_demo.c`. 
- `docs/persistence-lab.md`, `docs/action_plan.md`, `docs/injection.md`, `docs/how to escape EDR.md`, `docs/cover ur traces.md`, `docs/virology-project.txt`. 
- **Issue #4** persistence ; **PR #18** ; `SVC_PERSIST_MIN` **non testé Windows/Defender ON** ; script VM prêt (`persistence_vm_check.ps1`) ; pas `no detection`.

## Opérateur
```text
LIST
TASK agent-XXXX whoami ; RESULT agent-XXXX        # ~5s
TASK agent-XXXX SVC_PERSIST_MIN ; RESULT agent-XXXX
TASK agent-XXXX SVC_UNPERSIST_MIN ; RESULT agent-XXXX
TASK agent-XXXX SVC_PERSIST ; RESULT agent-XXXX
TASK agent-XXXX SVC_UNPERSIST ; RESULT agent-XXXX
```
PowerShell VM : `cd $env:TEMP; .\fsociety.exe` ou `& "$env:TEMP\fsociety.exe"`. 
Cleanup snapshot + `SVC_UNPERSIST_MIN`, `SVC_UNPERSIST`, `sc`, registre, `schtasks`, `config.dat`, `svc_status`, `WebCache\svchost.*`, quarantaine. 
