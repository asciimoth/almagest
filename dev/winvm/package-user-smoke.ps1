param([Parameter(Mandatory = $true)][string]$ArtifactDir)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$programFiles = Join-Path $env:ProgramFiles 'Almagest'
$programData = Join-Path $env:ProgramData 'Almagest'
# The running SSH service can still pass down the environment it had before MSI installation.
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$env:Path = [Environment]::ExpandEnvironmentVariables((@($machinePath, $userPath) -join ';').TrimEnd(';'))
$resolvedCli = Get-Command almagest-cli.exe -ErrorAction SilentlyContinue
if (-not $resolvedCli -or $resolvedCli.Source -ne (Join-Path $programFiles 'almagest-cli.exe')) {
    throw 'almagest-cli.exe is not available through PATH'
}
$probe = Join-Path $programFiles 'ordinary-user-write-probe'
$writeDenied = $false
try {
    [IO.File]::WriteAllText($probe, 'must not be written')
} catch {
    $writeDenied = $true
} finally {
    Remove-Item $probe -Force -ErrorAction SilentlyContinue
}
if (-not $writeDenied) { throw 'Ordinary user can write to Program Files' }

$cliStdout = Join-Path $ArtifactDir 'package-user-cli.stdout.txt'
$cliStderr = Join-Path $ArtifactDir 'package-user-cli.stderr.txt'
$cliProcess = Start-Process $resolvedCli.Source -ArgumentList @(
    '--url', 'pipe://machine', 'admin', 'ping', '--nonce', 'package-user-smoke'
) -RedirectStandardOutput $cliStdout -RedirectStandardError $cliStderr -Wait -PassThru
$cliExit = $cliProcess.ExitCode
$cliOutput = ((Get-Content -Raw $cliStdout -ErrorAction SilentlyContinue) +
    (Get-Content -Raw $cliStderr -ErrorAction SilentlyContinue))
Remove-Item $cliStdout, $cliStderr -Force -ErrorAction SilentlyContinue
if ($cliExit -ne 0 -or $cliOutput -notmatch 'package-user-smoke') {
    throw 'Delegated Almagest administrator cannot use pipe://machine'
}

$privateReadDenied = $false
try {
    Get-Content -Raw (Join-Path $programData 'protected_alm.hujson') | Out-Null
} catch {
    $privateReadDenied = $true
}
if (-not $privateReadDenied) { throw 'Ordinary user can read protected ProgramData' }

[ordered]@{
    schemaVersion = 1
    suite = 'windows-msi-package-smoke-user'
    outcome = 'passed'
    identity = (& whoami.exe | Out-String).Trim()
    programFilesWriteDenied = $writeDenied
    cliAvailableOnPath = $true
    machinePipeAccessGranted = $true
    cliExitCode = $cliExit
    cliOutput = $cliOutput.Trim()
    protectedConfigReadDenied = $privateReadDenied
} | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $ArtifactDir 'package-user-smoke.json') -Encoding utf8
