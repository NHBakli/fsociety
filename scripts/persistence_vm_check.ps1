#requires -RunAsAdministrator
<#
.SYNOPSIS
    Check the state of fsociety persistence in the Windows lab VM.

.DESCRIPTION
    Read-only check: reads the registry, SCM, WebCache files, and Defender
    status, then writes a JSON report to %TEMP%. Run it in the snapshotted VM
    as administrator.

    Phases:
      Detect   : full snapshot (services, WebCache, scheduled task, AV).
      Before   : snapshot + stopped svchost candidates already AUTO_START.
      After    : check that the selected service points to the implant.
      Cleanup  : check restoration (ServiceDll / start type).

.EXAMPLE
    .\persistence_vm_check.ps1 -Phase Before

.EXAMPLE
    .\persistence_vm_check.ps1 -Phase After -ServiceName EventSystem

.EXAMPLE
    .\persistence_vm_check.ps1 -Phase Cleanup -ServiceName EventSystem `
        -OriginalDll '%SystemRoot%\System32\EventSystem.dll' `
        -OriginalStartType Manual
#>
[CmdletBinding()]
param(
    [ValidateSet('Detect', 'Before', 'After', 'Cleanup')]
    [string]$Phase = 'Detect',

    [string]$ServiceName,

    [string]$ImplantDll = "$env:LOCALAPPDATA\Microsoft\Windows\WebCache\svchost.dll",

    [string]$OriginalDll,
    [string]$OriginalStartType,

    [string]$OutDir = $env:TEMP
)

$ErrorActionPreference = 'Stop'

$checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param(
        [string]$Name,
        [bool]$Ok,
        [string]$Detail = ''
    )
    $checks.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    $tag = if ($Ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1}" -f $tag, $Name)
    if ($Detail) { Write-Host ("       {0}" -f $Detail) }
}

function Get-ServiceDll {
    param([string]$Name)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name\Parameters"
    try {
        (Get-ItemProperty -Path $key -Name ServiceDll -ErrorAction Stop).ServiceDll
    } catch {
        $null
    }
}

function Get-ServiceInfo {
    param([string]$Name)
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
}

function Test-OurDll {
    param([string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\WebCache\\svchost\.dll$') -or
           ($Path -ieq $ImplantDll)
}

function Get-Candidates {
    $block = @(
        'WinDefend', 'SecurityHealthService', 'mpssvc', 'wuauserv', 'BITS',
        'RpcSs', 'DcomLaunch', 'EventLog', 'Schedule', 'Power', 'PlugPlay',
        'SamSs', 'LSM', 'BrokerInfrastructure', 'CoreMessagingRegistrar'
    )
    Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.State -eq 'Stopped' -and
            $_.StartMode -eq 'Auto' -and
            $_.PathName -match '(?i)svchost\.exe' -and
            $block -notcontains $_.Name
        } |
        ForEach-Object {
            $dll = Get-ServiceDll $_.Name
            if ($dll -and -not (Test-OurDll $dll)) {
                [pscustomobject]@{
                    Name       = $_.Name
                    ServiceDll = $dll
                    StartMode  = $_.StartMode
                    State      = $_.State
                }
            }
        } |
        Select-Object -First 10
}

function Get-WebCacheFiles {
    $dir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WebCache'
    if (Test-Path $dir) {
        Get-ChildItem -Path $dir -Force -ErrorAction SilentlyContinue |
            Select-Object Name, Length, LastWriteTime
    }
}

function Get-ScheduledPersistence {
    Get-ScheduledTask -TaskName 'MicrosoftEdgeUpdateTaskMachineCore' -ErrorAction SilentlyContinue |
        Select-Object TaskName, State
}

function Get-DefenderState {
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        [pscustomobject]@{
            AntivirusEnabled   = $s.AntivirusEnabled
            RealTimeProtection = $s.RealTimeProtectionEnabled
            SignatureVersion   = $s.AntivirusSignatureVersion
        }
    } catch {
        [pscustomobject]@{ Error = $_.Exception.Message }
    }
}

function Get-ImplantServices {
    # Services whose ServiceDll already points to WebCache\svchost.dll.
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    Get-ChildItem -Path $root -ErrorAction SilentlyContinue | ForEach-Object {
        $dll = Get-ServiceDll $_.PSChildName
        if (Test-OurDll $dll) {
            [pscustomobject]@{ Name = $_.PSChildName; ServiceDll = $dll }
        }
    }
}

Write-Host "== fsociety persistence check =="
Write-Host "Phase    : $Phase"
Write-Host "Machine  : $env:COMPUTERNAME"
Write-Host "User     : $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
Write-Host "Target DLL: $ImplantDll"
Write-Host ''

$report = [ordered]@{
    phase           = $Phase
    timestamp       = (Get-Date).ToString('o')
    computer        = $env:COMPUTERNAME
    user            = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    implantDll      = $ImplantDll
    defender        = (Get-DefenderState)
    scheduledTask   = @(Get-ScheduledPersistence)
    webCacheFiles   = @(Get-WebCacheFiles)
    implantServices = @(Get-ImplantServices)
    candidates      = @()
    service         = $null
    checks          = $null
}

if ($Phase -in @('Before', 'Detect')) {
    $report.candidates = @(Get-Candidates)
    Write-Host '-- svchost candidates (stopped, AUTO_START, ServiceDll present) --'
    if ($report.candidates.Count -eq 0) {
        Write-Host 'No candidate found.'
    } else {
        $report.candidates | Format-Table -AutoSize | Out-String | Write-Host
    }
    Add-Check -Name 'Already hijacked services listed' `
              -Ok ($null -ne $report.implantServices) `
              -Detail ("{0} service(s) with WebCache ServiceDll" -f $report.implantServices.Count)
}

if ($Phase -in @('After', 'Cleanup')) {
    if (-not $ServiceName) {
        throw 'ServiceName is required for the After and Cleanup phases.'
    }

    $svc = Get-ServiceInfo $ServiceName
    if (-not $svc) { throw "Service not found: $ServiceName" }

    $dll = Get-ServiceDll $ServiceName
    $report.service = [pscustomobject]@{
        Name           = $ServiceName
        State          = $svc.State
        StartMode      = $svc.StartMode
        ServiceDll     = $dll
        ProcessId      = $svc.ProcessId
        FailureActions = (& sc.exe qfailure $ServiceName 2>&1 | Out-String)
    }
    Write-Host '-- service state --'
    $report.service | Format-List | Out-String | Write-Host

    if ($Phase -eq 'After') {
        Add-Check -Name 'ServiceDll points to the implant' `
                  -Ok (Test-OurDll $dll) `
                  -Detail "ServiceDll=$dll"
        Add-Check -Name 'Automatic start' `
                  -Ok ($svc.StartMode -eq 'Auto') `
                  -Detail "StartMode=$($svc.StartMode)"
        Add-Check -Name 'Service is running' `
                  -Ok ($svc.State -eq 'Running') `
                  -Detail "State=$($svc.State), PID=$($svc.ProcessId)"
        Add-Check -Name 'Failure action configured' `
                  -Ok ($report.service.FailureActions -match '(?i)RESTART|RED[EÉ]MARRER|RELANCER') `
                  -Detail 'sc qfailure must contain RESTART (SVC_PERSIST mode)'
        $hostProcess = Get-Process -Id $svc.ProcessId -ErrorAction SilentlyContinue
        Add-Check -Name 'Hosted by svchost.exe' `
                  -Ok ($hostProcess -and $hostProcess.ProcessName -ieq 'svchost') `
                  -Detail "Process=$(if ($hostProcess) { $hostProcess.ProcessName } else { 'n/a' })"
    } else {
        Add-Check -Name 'ServiceDll restored (no longer the implant)' `
                  -Ok (-not (Test-OurDll $dll)) `
                  -Detail "ServiceDll=$dll"
        if ($OriginalDll) {
            Add-Check -Name 'ServiceDll equals the original' `
                      -Ok ($dll -ieq $OriginalDll) `
                      -Detail "expected=$OriginalDll"
        }
        if ($OriginalStartType) {
            Add-Check -Name 'Start type restored' `
                      -Ok ($svc.StartMode -ieq $OriginalStartType) `
                      -Detail "expected=$OriginalStartType, current=$($svc.StartMode)"
        }
        Add-Check -Name 'No service still points to WebCache' `
                  -Ok (@($report.implantServices).Count -eq 0) `
                  -Detail ("{0} service(s) remaining" -f @($report.implantServices).Count)
    }
}

$report.checks = @($checks)
$failed = @($checks | Where-Object { -not $_.Ok }).Count

$path = Join-Path $OutDir ("persistence-{0}-{1}.json" -f $Phase, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$report | ConvertTo-Json -Depth 8 | Set-Content -Path $path -Encoding UTF8
Write-Host ''
Write-Host "Report: $path"
Write-Host ("Result: {0} check(s) OK, {1} failure(s)" -f ($checks.Count - $failed), $failed)

if ($failed -gt 0) { exit 1 }
exit 0
