#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('auto', 'msvc', 'gcc', 'clang')]
    [string]$Compiler = 'auto',
    [string]$EnvironmentLabel = 'non renseigne',
    [string]$ProtectionLabel = 'non renseignee',
    [ValidateRange(1, 600)]
    [int]$CompileTimeoutSeconds = 60,
    [ValidateRange(1, 120)]
    [int]$TestTimeoutSeconds = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Utf8File {
    param([string]$Path, [string]$Text)
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

# Windows CRT quoting, including quotes and a trailing backslash in a path.
# No command interpreter is involved in launching the compiler or test binary.
function ConvertTo-NativeArgument {
    param([AllowEmptyString()][string]$Value)
    $result = [Text.StringBuilder]::new()
    [void]$result.Append('"')
    $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') { $slashes++; continue }
        if ($character -eq '"') {
            [void]$result.Append(('\' * (2 * $slashes + 1)))
        } else {
            [void]$result.Append(('\' * $slashes))
        }
        [void]$result.Append($character)
        $slashes = 0
    }
    [void]$result.Append(('\' * (2 * $slashes)))
    [void]$result.Append('"')
    return $result.ToString()
}

function Invoke-BoundedProcess {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory,
        [int]$TimeoutSeconds
    )
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = (($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ }) -join ' ')
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        if (-not $process.Start()) { throw "Impossible de lancer $FilePath." }
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut -and -not $process.HasExited) {
            # Stop only the process started above and its children (cl may start link).
            $killInfo = [Diagnostics.ProcessStartInfo]::new()
            $killInfo.FileName = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            $killInfo.Arguments = '/PID ' + $process.Id + ' /T /F'
            $killInfo.UseShellExecute = $false
            $killInfo.CreateNoWindow = $true
            $killInfo.RedirectStandardOutput = $true
            $killInfo.RedirectStandardError = $true
            $killer = [Diagnostics.Process]::Start($killInfo)
            try {
                if (-not $killer.WaitForExit(5000)) { $killer.Kill() }
            } finally { $killer.Dispose() }
            if (-not $process.WaitForExit(5000)) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Arret du processus impossible.' }
            }
        }
        $readers = [Threading.Tasks.Task[]]@($outTask, $errTask)
        if (-not [Threading.Tasks.Task]::WaitAll($readers, 5000)) {
            throw 'La fermeture des sorties du processus a depasse le delai.'
        }
        $watch.Stop()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            TimedOut = $timedOut
            StdOut = $outTask.Result
            StdErr = $errTask.Result
            DurationMs = $watch.ElapsedMilliseconds
        }
    } finally { $process.Dispose() }
}

function Find-CCompiler {
    param([string]$Requested)
    $kinds = if ($Requested -eq 'auto') { @('msvc', 'gcc', 'clang') } else { @($Requested) }
    foreach ($kind in $kinds) {
        $binary = @{ msvc = 'cl.exe'; gcc = 'gcc.exe'; clang = 'clang.exe' }[$kind]
        $command = Get-Command $binary -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { return [pscustomobject]@{ Kind = $kind; Path = $command.Source } }
    }
    throw 'Compilateur C introuvable dans PATH. Utiliser Developer PowerShell (MSVC), ou ajouter GCC/Clang Windows au PATH.'
}

function Get-ObservedEnvironment {
    param([string]$Root)
    $observed = [ordered]@{
        platform = [Environment]::OSVersion.Platform.ToString()
        os_version = [Environment]::OSVersion.VersionString
        os_caption = $null
        os_build = $null
        os_64_bit = [Environment]::Is64BitOperatingSystem
        powershell_version = $PSVersionTable.PSVersion.ToString()
        git_commit = $null
        working_tree_dirty = $null
    }
    try {
        $windows = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $observed.os_caption = $windows.Caption
        $observed.os_build = $windows.BuildNumber
    } catch { }
    $git = Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($git) {
        try {
            $top = Invoke-BoundedProcess $git.Source @('-C', $Root, 'rev-parse', '--show-toplevel') $Root 5
            # Do not attribute a staging directory to a different parent repository.
            if ($top.ExitCode -eq 0 -and -not $top.TimedOut -and
                [IO.Path]::GetFullPath($top.StdOut.Trim()).TrimEnd('\') -eq $Root.TrimEnd('\')) {
                $revision = Invoke-BoundedProcess $git.Source @('-C', $Root, 'rev-parse', 'HEAD') $Root 5
                $state = Invoke-BoundedProcess $git.Source @('-C', $Root, 'status', '--porcelain') $Root 5
                if ($revision.ExitCode -eq 0 -and -not $revision.TimedOut) { $observed.git_commit = $revision.StdOut.Trim() }
                if ($state.ExitCode -eq 0 -and -not $state.TimedOut) { $observed.working_tree_dirty = [bool]$state.StdOut.Trim() }
            }
        } catch { }
    }
    return $observed
}

function ConvertTo-XmlText {
    param([AllowEmptyString()][string]$Text)
    return [Security.SecurityElement]::Escape(($Text -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', ''))
}

function ConvertTo-MarkdownCell {
    param([AllowEmptyString()][string]$Text)
    return ($Text -replace '\|', '\|' -replace '[\r\n]+', ' ')
}

function Write-CampaignReports {
    param([string]$Directory, [System.Collections.IDictionary]$Report)
    Write-Utf8File (Join-Path $Directory 'results.json') (($Report | ConvertTo-Json -Depth 10) + "`n")
    $csvRows = @($Report.tests | ForEach-Object {
        [pscustomobject]@{
            id = $_.id; name = $_.name; status = $_.status; detail = $_.detail
            os = $Report.observed.os_caption; os_build = $Report.observed.os_build
            environment_declared = $Report.declared.environment
            protection_declared = $Report.declared.protection
        }
    })
    Write-Utf8File (Join-Path $Directory 'matrix.csv') (($csvRows | ConvertTo-Csv -NoTypeInformation) -join "`r`n")
    $blocked = if ($Report.status -eq 'BLOCKED') { 1 } else { 0 }
    $xml = [Collections.Generic.List[string]]::new()
    $xml.Add('<?xml version="1.0" encoding="UTF-8"?>')
    $xml.Add(('<testsuite name="common-xor" tests="{0}" failures="{1}" errors="{2}" skipped="{3}">' -f
        ($Report.tests.Count + $blocked), $Report.totals.FAIL, $blocked, $Report.totals.NOT_RUN))
    $xml.Add('<properties><property name="scope" value="common/src/xor.c uniquement"/></properties>')
    foreach ($testCase in $Report.tests) {
        $xml.Add(('<testcase name="{0}: {1}" classname="common.xor">' -f
            (ConvertTo-XmlText $testCase.id), (ConvertTo-XmlText $testCase.name)))
        if ($testCase.status -eq 'FAIL') { $xml.Add(('<failure message="{0}"/>' -f (ConvertTo-XmlText $testCase.detail))) }
        if ($testCase.status -eq 'NOT_RUN') { $xml.Add(('<skipped message="{0}"/>' -f (ConvertTo-XmlText $testCase.detail))) }
        $xml.Add('</testcase>')
    }
    if ($blocked) {
        $xml.Add(('<testcase name="Compilation ou execution" classname="infrastructure"><error message="{0}"/></testcase>' -f (ConvertTo-XmlText $Report.reason)))
    }
    $xml.Add('</testsuite>')
    Write-Utf8File (Join-Path $Directory 'junit.xml') (($xml -join "`n") + "`n")

    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('# Tests natifs C : common/xor')
    $lines.Add('')
    $lines.Add('Ce rapport couvre la fonction reelle common/src/xor.c, compilee avec common/tests/test_xor.c. Il ne valide aucun autre module ni une autre configuration de VM ou de protection.')
    $lines.Add('')
    $lines.Add('- Statut : ' + $Report.status)
    $lines.Add('- Debut UTC observe : ' + $Report.started_at)
    $lines.Add('- Fin UTC observee : ' + $Report.finished_at)
    $lines.Add('- OS observe : ' + $Report.observed.os_caption + ' (build ' + $Report.observed.os_build + ')')
    $lines.Add('- PowerShell observe : ' + $Report.observed.powershell_version)
    $lines.Add('- Environnement declare : ' + (ConvertTo-MarkdownCell $Report.declared.environment))
    $lines.Add('- Protection declaree, non verifiee : ' + (ConvertTo-MarkdownCell $Report.declared.protection))
    $lines.Add('- Commit : ' + $Report.observed.git_commit)
    $lines.Add('- Modifications locales : ' + $Report.observed.working_tree_dirty)
    if ($Report.compiler) { $lines.Add('- Compilateur observe : ' + (ConvertTo-MarkdownCell $Report.compiler.version)) }
    if ($Report.reason) { $lines.Add('- Detail : ' + (ConvertTo-MarkdownCell $Report.reason)) }
    $lines.Add('')
    $lines.Add('| ID | Test | Statut | Detail |')
    $lines.Add('|---|---|---|---|')
    foreach ($testCase in $Report.tests) {
        $lines.Add(('| {0} | {1} | {2} | {3} |' -f $testCase.id, (ConvertTo-MarkdownCell $testCase.name),
            $testCase.status, (ConvertTo-MarkdownCell $testCase.detail)))
    }
    $lines.Add('')
    $lines.Add('Les empreintes SHA-256 des sources, les options du compilateur et les sorties brutes sont conservees avec cette campagne. Les etiquettes VM/AV sont declaratives.')
    Write-Utf8File (Join-Path $Directory 'summary.md') (($lines -join "`n") + "`n")
}

function Invoke-NativeTestCampaign {
    $root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $started = [DateTime]::UtcNow
    $campaign = $started.ToString('yyyy-MM-ddTHH-mm-ss-fffZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $directory = Join-Path $root ('build\tests\' + $campaign)
    [void][IO.Directory]::CreateDirectory($directory)
    $expectedIds = @(1..12 | ForEach-Object { 'XOR-{0:D2}' -f $_ })
    $report = [ordered]@{
        schema_version = 1
        scope = 'common/src/xor.c uniquement; aucune validation des autres programmes du depot'
        started_at = $started.ToString('o'); finished_at = $null
        status = 'BLOCKED'; reason = $null
        observed = Get-ObservedEnvironment $root
        declared = [ordered]@{ environment = $EnvironmentLabel; protection = $ProtectionLabel }
        compiler = $null; source_sha256 = [ordered]@{}
        totals = [ordered]@{ PASS = 0; FAIL = 0; NOT_RUN = $expectedIds.Count }
        tests = @($expectedIds | ForEach-Object {
            [pscustomobject]@{ id = $_; name = $_; status = 'NOT_RUN'; detail = 'Compilation et execution non terminees.' }
        })
    }
    foreach ($log in @('build.stdout.log', 'build.stderr.log', 'test.stdout.log', 'test.stderr.log')) {
        Write-Utf8File (Join-Path $directory $log) ''
    }
    $exitCode = 2
    try {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Ce script doit etre execute dans Windows.' }
        $sourceNames = @('common/tests/test_xor.c', 'common/src/xor.c', 'common/include/xor.h')
        foreach ($name in $sourceNames) {
            $path = Join-Path $root $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Source requise absente : $name" }
            $report.source_sha256[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        $selected = Find-CCompiler $Compiler
        if ($selected.Kind -eq 'msvc') {
            # cl without source arguments can print the linker's version instead.
            $fileVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($selected.Path).FileVersion
            if ([string]::IsNullOrWhiteSpace($fileVersion)) { throw 'Version du fichier cl.exe indisponible.' }
            $versionText = 'MSVC cl.exe ' + $fileVersion.Trim()
            $versionSource = 'executable_file_version'
        } else {
            $version = Invoke-BoundedProcess $selected.Path @('--version') $directory 5
            if ($version.TimedOut) { throw 'Identification du compilateur expiree.' }
            if ($version.ExitCode -ne 0) { throw 'Identification du compilateur impossible.' }
            $versionText = (($version.StdOut + "`n" + $version.StdErr).Trim() -split '\r?\n' | Select-Object -First 3) -join ' '
            if ([string]::IsNullOrWhiteSpace($versionText)) { throw 'Version du compilateur vide.' }
            $versionSource = 'version_command'
        }
        $exe = Join-Path $directory 'test_xor.exe'
        $testSource = Join-Path $root 'common/tests/test_xor.c'
        $moduleSource = Join-Path $root 'common/src/xor.c'
        if ($selected.Kind -eq 'msvc') {
            $compileArguments = @('/nologo', '/std:c11', '/W4', '/WX', '/TC', '/UNDEBUG', '/utf-8',
                $testSource, $moduleSource, ('/Fe' + $exe), ('/Fo' + $directory + '\'))
        } else {
            $compileArguments = @('-std=c11', '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-UNDEBUG',
                $testSource, $moduleSource, '-o', $exe)
        }
        $report.compiler = [ordered]@{ kind = $selected.Kind; path = $selected.Path; version = $versionText; version_source = $versionSource; arguments = $compileArguments }
        $build = Invoke-BoundedProcess $selected.Path $compileArguments $directory $CompileTimeoutSeconds
        Write-Utf8File (Join-Path $directory 'build.stdout.log') $build.StdOut
        Write-Utf8File (Join-Path $directory 'build.stderr.log') $build.StdErr
        if ($build.TimedOut) { throw "Compilation interrompue apres $CompileTimeoutSeconds secondes." }
        if ($build.ExitCode -ne 0) { throw "Compilation impossible (code $($build.ExitCode)); voir build.stdout.log et build.stderr.log." }
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Compilation sans executable de tests.' }
        $run = Invoke-BoundedProcess $exe @('--json') $directory $TestTimeoutSeconds
        Write-Utf8File (Join-Path $directory 'test.stdout.log') $run.StdOut
        Write-Utf8File (Join-Path $directory 'test.stderr.log') $run.StdErr
        if ($run.TimedOut) { throw "Tests interrompus apres $TestTimeoutSeconds secondes." }
        if ($run.ExitCode -notin @(0, 1)) { throw "Execution anormale des tests (code $($run.ExitCode))." }
        $data = $run.StdOut | ConvertFrom-Json
        if ($data.schema_version -ne 1 -or $data.suite -ne 'common/xor' -or @($data.tests).Count -ne $expectedIds.Count) {
            throw 'Resultat JSON incomplet ou suite inattendue.'
        }
        $actualIds = @($data.tests | ForEach-Object { $_.id } | Sort-Object)
        if (($actualIds -join ',') -cne ($expectedIds -join ',')) { throw 'Identifiants de tests manquants, dupliques ou inattendus.' }
        foreach ($case in $data.tests) {
            if ($case.status -cnotin @('PASS', 'FAIL') -or $case.name -isnot [string] -or $case.detail -isnot [string]) {
                throw 'Entree de resultat invalide.'
            }
        }
        $passed = @($data.tests | Where-Object { $_.status -ceq 'PASS' }).Count
        $failed = @($data.tests | Where-Object { $_.status -ceq 'FAIL' }).Count
        if ($data.passed -ne $passed -or $data.failed -ne $failed -or ($run.ExitCode -eq 0) -ne ($failed -eq 0)) {
            throw 'Totaux ou code de sortie incoherents avec les resultats.'
        }
        $report.tests = @($data.tests)
        $report.totals = [ordered]@{ PASS = $passed; FAIL = $failed; NOT_RUN = 0 }
        $report.status = if ($failed -eq 0) { 'PASS' } else { 'FAIL' }
        $exitCode = if ($failed -eq 0) { 0 } else { 1 }
    } catch {
        $report.reason = $_.Exception.Message
    }
    $report.finished_at = [DateTime]::UtcNow.ToString('o')
    Write-CampaignReports $directory $report
    Write-Host ('{0}: PASS={1} FAIL={2} NOT_RUN={3}' -f $report.status, $report.totals.PASS, $report.totals.FAIL, $report.totals.NOT_RUN)
    if ($report.reason) { Write-Host $report.reason }
    Write-Host ('Rapports : ' + $directory)
    return $exitCode
}

if ($MyInvocation.InvocationName -ne '.') {
    try { exit (Invoke-NativeTestCampaign) }
    catch { [Console]::Error.WriteLine('Erreur du lanceur : ' + $_.Exception.Message); exit 2 }
}
