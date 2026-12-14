# Plan d'implémentation — whiterose (évasion)

> Objectif : réduire la détection (statique **et** comportementale) de l'implant
> et du loader face à Windows Defender, **sans jamais garantir** l'indétectabilité.
> Cadre : lab isolé, Defender ON, HVCI/VBS ON. Aucun contournement UAC ni
> désactivation de l'AV (hors méthode, cf. `docs/CONTEXT.md`).

## État actuel

- `whiterose` est **minimal** : `wr_xor_copy`, `wr_xor_match`, `wr_decode_string`,
  `wr_resolve` (GetProcAddress). Obfuscation statique des strings/imports uniquement.
- Injection : `CreateRemoteThread` + `VirtualAllocEx` + `WriteProcessMemory`
  (résolus dynamiquement), stub réfléchi RW→RX.
- Détections observées (VM, 13/12/2026 — **avant** obfuscation Phase 5) :
  - `Trojan:Win32/Bearfoos.B!ml` — **statique**, sur le loader `fsociety.exe`.
  - `Behavior:Win32/Persistence.A!ml` — **comportementale**, sur `WebCache\svchost.tmp`.
  - `Behavior:Win32/DefenseEvasion.A!ml` — **comportementale**, sur `WebCache\svchost.exe`.
  - Après la Phase 5 : plus de flag statique (QuickScan + `Get-MpThreatDetection`
    vides, 14/12/2026) — voir `docs/t6-antivirus.md`.

## Le distinguo fondamental

| Type | Ce que Defender voit | Traité par |
|---|---|---|
| Statique | le contenu du binaire (strings, entropie, opcodes) | Phases 4-5 |
| Comportemental | les actions (injection, hijack, drop de DLL) | Phases 1-3 + 6 |

Une obfuscation de binaire (Phases 4-5) **ne change pas** une détection
comportementale (`Persistence.A!ml`, `DefenseEvasion.A!ml`). C'est le point clé
du plan : ne pas confondre « binaire plus propre » et « comportement plus furtif ».

## Phase 0 — Harnais de mesure (prérequis)

- Script de mesure avant/après (rebuild → déploiement VM → `Get-MpThreatDetection`
  → export JSON), pour comparer objectivement deux builds.
- **Critère** : pouvoir dire « tel flag a disparu/apparu » de façon reproductible.

## Phase 1 — Syscalls directs

Remplacer les API kernel32 hookées par leurs **syscalls natifs** (numéros lus
dynamiquement dans `ntdll`, stables sur build 19045).

- `VirtualAllocEx` → `NtAllocateVirtualMemory`
- `WriteProcessMemory` → `NtWriteVirtualMemory`
- `VirtualProtectEx` → `NtProtectVirtualMemory`
- `CreateRemoteThread` → `NtCreateThreadEx`
- Localisation : `implant/src/modules/injection/injection.c` + nouveau module
  `implant/src/modules/whiterose/wr_syscall.*`.
- **Cible** : `DefenseEvasion.A!ml` (le pattern `CreateRemoteThread`+`WriteProcessMemory`).
- **Risques** : HVCI/VBS peut limiter les syscalls bruts ; numéros dépendants de la
  version (build 19045 seulement) ; **la séquence `0F 05` (`syscall`) est elle-même
  un signal statique** → à obfusquer (Phase 5).
- **Statut** : ✅ implémentée (compile + tests hôte verts) — résolution SSN
  (`wr_sys_ssn_from_stub`), stub générique 6-args (`wr_sys_dispatch`), stub dédié
  `NtCreateThreadEx` 11-args (`wr_sys_create_thread`), re-câblage de
  `injection.c` (alloc/write/protect/thread → `Nt*`) avec **fallback kernel32**
  (préserve les tests hôte sous Wine). **Reste à valider en VM** : injection réelle
  + mesure Defender (Phase 0).

## Phase 2 — Unhooking de ntdll

Recharger une copie propre de `ntdll.dll` (`\KnownDlls` ou disque) et écraser la
section `.text` en mémoire pour retirer les hooks userland.
- **Cible** : les hooks EDR qui interceptent `Nt*` avant exécution.
- **Critère** : hash des premiers octets restauré.

## Phase 3 — Alternative d'injection

Éviter la signature `CreateRemoteThread` elle-même :
- `QueueUserAPC` (injection APC), ou
- écrire le payload dans une section légitime existante (moins de `VirtualAllocEx`).
- **Critère** : plus de `CreateRemoteThread`/`VirtualAllocEx` sur le chemin critique.

## Phase 4 — Anti-VM / anti-debug / autodestruction

- Détection VM/sandbox (artefacts VMware, `cpuid`, registre) → sortie propre.
- Anti-debug (PEB `BeingDebugged`, `NtQueryInformationProcess`).
- Auto-suppression si environnement suspect.
- **Cible** : éviter que le sandbox Defender déclenche le ML.

## Phase 5 — Obfuscation statique du loader

Réduire le ML statique (`Bearfoos.B!ml`) :
- obfuscation des strings : **✅ fait** — toutes les chaînes sensibles sont XOR
  (privilèges, `LocalSystem`, blocklist de services, noms d'API advapi32/user32,
  patterns credscan, messages `hijack`/`restore`, C2 host). IAT vidée des API de
  persistance/élévation/keylog/injection (résolution `GetProcAddress`). Plus de
  `WinDefend`/`SetWindowsHookEx`/`hijack`/`persist` en clair.
  - *stack strings* (remplacer les buffers XOR longs par de la construction à
    l'exécution) reste une piste optionnelle, non prioritaire.
- réduction de l'entropie/section suspecte : entropie nominale (`.text` ≈ 6.1,
  `.rdata` ≈ 5.3 bits/octet, aucune section > 7.0) depuis le retrait du packer.
- obfuscation des opcodes `syscall` (`0F 05`) introduits par la Phase 1 :
  **✅ fait** — les stubs `wr_sys_dispatch`/`wr_sys_create_thread` ne contiennent
  plus `syscall` ; ils `jmp`/`call` un gadget `syscall; ret` résolu dans `ntdll`
  (`wr_sys_resolve_gadget`). Vérifié : `0F 05` absent de la section `.text`.
- **Packer section-crypter retiré** (`pack_payload.py`) : lui-même flaggé
  `DefenseEvasion.A!ml`, donc supprimé du dépôt — la piste reste notée ici.
- **Critère** : `strings`/entropie → moins de signaux statiques, `Bearfoos` atténué.

## Phase 6 — Persistance : le problème de fond (honnête)

`Persistence.A!ml` détecte **le comportement** « drop DLL + hijack `ServiceDll` ».
Aucune phase 1-5 ne change ce comportement. Deux options :
- **(6a)** Accepter la détection et la documenter (T6) — livrable déjà valable.
- **(6b)** Changer de technique de persistance vers une moins surveillée (tâche
  planifiée déguisée, COM hijack, clé `Run` dans un emplacement discret), et
  adapter `fivenine` en conséquence.

## Priorité recommandée

1. **Phase 0** (mesure) — débloque tout.
2. **Phase 1** (syscalls) — plus gros gain comportemental.
3. **Phase 5** (statique) — gain rapide sur `Bearfoos`.
4. Phases 2-3-4 — incrémentales.
5. **Phase 6** — décision produit, pas que technique.

## Contraintes transverses (obligatoires)

- C17, fonctions ≤ 50 lignes, Doxygen, `make check` vert à chaque phase.
- Tout code Win32 reste compilable MinGW et **testable sur l'hôte** (Wine/`make test`)
  avant la VM.
- Chaque phase : commenter *pourquoi*, documenter la trace observable et la limite
  connue (`CODE_STANDARDS.md` §13).
- **Aucune fonctionnalité présentée comme validée sans test en VM.**
