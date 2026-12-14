# T6 — Point antivirus (mesure honnête)

> Date : 14 déc 2026. VM Windows 10 22H2, Defender ON, HVCI/VBS ON.

## Méthode

```powershell
Get-MpThreatDetection | Format-List ThreatID, Resources, InitialDetectionTime
.\fsociety.exe                      # déploiement du build obfusqué (Phase 5)
Start-MpScan -ScanType QuickScan
Get-MpThreatDetection
```

## Avant (build pré-obfuscation, 13/12/2026)

| Flag | Type | Cible |
|---|---|---|
| `Trojan:Win32/Bearfoos.B!ml` | statique | loader `fsociety.exe` |
| `Behavior:Win32/Persistence.A!ml` | comportemental | `WebCache\svchost.tmp` |
| `Behavior:Win32/DefenseEvasion.A!ml` | comportemental | `WebCache\svchost.exe` |

*(Un `Wacapew.C!ml` statique a aussi été observé pendant le travail
d'obfuscation, puis retiré.)*

## Après (build obfusqué — Phase 5)

- `Start-MpScan -ScanType QuickScan` : **aucune détection**.
- `Get-MpThreatDetection` : **vide** (aucun flag restant).

## Limites (honnêteté)

- Le `QuickScan` confirme surtout la disparition du flag **statique**
  (`Bearfoos.B!ml` / `Wacapew.C!ml`) : le binaire obfusqué n'est plus flaggé.
- Les flags **comportementaux** (`Persistence.A!ml`, `DefenseEvasion.A!ml`) ne
  se déclenchent que lors des actions (drop de DLL + hijack `ServiceDll`), pas
  sur un scan statique : ils peuvent réapparaître selon le comportement observé.
- **Aucune garantie de non-détection** n'est donnée : ceci mesure un build
  précis, un jour précis, sur une VM précise.
- Le re-upload VirusTotal comparatif n'a pas été fait ici.
