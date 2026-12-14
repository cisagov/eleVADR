<#
.SYNOPSIS
    Sets up and starts eleVADR on a new Windows machine.

.DESCRIPTION
    Installs what is missing (Python 3.12+, Node.js 22.x, Docker Desktop), makes sure Docker is running,
    runs first_run_elevadr.bat, pre-pulls the Zeek image, starts the app, and opens the browser.

    Safe to run again: every step checks first and skips what is already done. If a step needs a restart
    or a click from you (for example accepting Docker Desktop's first-run agreement), the script says so;
    just run it again afterwards.

    Before each step the script says what it is about to do and waits for a key press, so nothing happens
    by surprise. Press any key to continue or Q to quit; running it again picks up where it stopped.

    The one thing you type is the administrator password, when first_run_elevadr.bat asks for it.

.PARAMETER InstallRoot
    Where to copy eleVADR when it is found inside a cloud-synced folder such as OneDrive (default C:\eleVADR).
.PARAMETER InPlace
    Never copy; set up in the folder this script is in.
.PARAMETER NoStart
    Set up but do not start the app.
.PARAMETER NoBrowser
    Do not open the browser at the end.
.PARAMETER Yes
    Do not wait for a key press before each step (for unattended or IT-managed runs). The Docker license
    question is still asked unless -AcceptDockerLicense is also given.
.PARAMETER AcceptDockerLicense
    Skip the Docker Desktop license question (for IT-managed deployments where this has been decided).
.PARAMETER CheckOnly
    Only report what is installed and what is missing, then exit. Changes nothing.
.PARAMETER SkipDocker
    TESTING ONLY. Treat Docker Desktop as present and working: do not check for it, install it or wait for it. Setup
    does everything that does not need Docker (Python, Node.js, certificates, folder copy) and then stops before
    first-run setup, which needs Docker for the database and Zeek.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = 'C:\eleVADR',
    [switch]$InPlace,
    [switch]$NoStart,
    [switch]$NoBrowser,
    [Alias('Unattended')]
    [switch]$Yes,
    [switch]$AcceptDockerLicense,
    [switch]$CheckOnly,
    [switch]$SkipDocker,
    # Internal: used when this script re-launches itself with administrator rights.
    [switch]$ElevatedInstall,
    [string]$Install = '',
    [string]$ForUser = ''
)

$ErrorActionPreference = 'Stop'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

$script:MinPython = [version]'3.12'
$script:NodeMajor = 22
$script:MinNode = [version]'22.22.3'
# Python 3.12 no longer gets new Windows installers; 3.12.10 is the last one. Used only if winget is unavailable.
$script:PythonFallbackUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe'
$script:PythonFallbackSha256 = '67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb'
$script:DockerInstallerUrl = 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe'
$script:DockerVolume = 'elevadr-mongodb-data'
$script:DockerWaitSeconds = 300

# ----------------------------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------------------------
function Write-Step([string]$Text) { Write-Host ''; Write-Host "=== $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text)   { Write-Host "  [OK]   $Text" -ForegroundColor Green }
function Write-Info([string]$Text) { Write-Host "  $Text" }
function Write-Warn([string]$Text) { Write-Host "  [NOTE] $Text" -ForegroundColor Yellow }

function Stop-Setup([string]$Message) { throw [System.InvalidOperationException]::new($Message) }

# One key press from the keyboard; falls back to a typed line where raw key reads are not available.
function Read-StepKey {
    try {
        $key = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
        Write-Host ''
        return [string]$key.Character
    } catch {
        return (Read-Host)
    }
}

# Tell the user what the next step will do, then wait for a key press. Q quits; any other key continues.
function Confirm-Step([string]$Title, [string[]]$Details = @()) {
    Write-Host ''
    Write-Host "  NEXT: $Title" -ForegroundColor White
    foreach ($detail in $Details) { Write-Host "    - $detail" }
    if ($Yes) { return }
    Write-Host '  Press any key to continue, or Q to quit... ' -NoNewline -ForegroundColor Yellow
    $key = Read-StepKey
    if ($key -match '^\s*(?i:q)') {
        Write-Host ''
        Stop-Setup 'Stopped at your request. Nothing further was changed. Run this again any time to continue where it left off.'
    }
}

function Test-IsWindowsHost {
    if ($PSVersionTable.PSEdition -eq 'Core') { return [bool]$IsWindows }
    return $true
}

function Test-IsAdmin {
    try {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# True when an error message or winget exit code means the computer does not trust the certificate a website presented.
function Test-TrustFailure($Text) {
    if ($null -eq $Text) { return $false }
    $value = [string]$Text
    # -2147012851 is winget's 0x80072F0D (ERROR_INTERNET_INVALID_CA).
    return ($value -match '(?i)trust relationship|SSL/TLS secure channel|certificate (chain|verification)|UntrustedRoot|PartialChain|RemoteCertificate|invalid peer certificate|UnknownIssuer|-2147012851|0x80072F0D')
}

function Get-TrustAdvice {
    return ("This computer does not trust the certificate that the network presents for secure websites. That usually means the network inspects secure traffic and signs it with its own certificate, which a new computer has not been told to trust.`n" +
            "  What to do: ask your IT team for the organization's root certificate (a .cer or .crt file). Then open PowerShell as administrator and run:`n" +
            "      certutil -addstore -f Root `"C:\path\to\certificate.cer`"`n" +
            "  (or double-click the file, choose Install Certificate, Local Machine, and place it in Trusted Root Certification Authorities). Then run this setup again.`n" +
            "  On a work computer that is joined to the organization the certificate is normally already installed, so trying there, or from a network without inspection, also works. Setup never turns certificate checking off.")
}

function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($machine, $user) | Where-Object { $_ }
    if ($parts.Count -gt 0) { $env:Path = ($parts -join ';') }
}

# Run a native program without PowerShell turning stderr text into terminating errors.
function Invoke-Native {
    param([string]$File, [string[]]$Arguments = @())
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $text = (& $File @Arguments 2>&1 | Out-String)
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $text }
    } catch {
        return [pscustomobject]@{ ExitCode = 9009; Output = $_.Exception.Message }
    } finally {
        $ErrorActionPreference = $saved
    }
}

function ConvertTo-VersionOrNull([string]$Text) {
    if (-not $Text) { return $null }
    $m = [regex]::Match($Text, '(\d+)\.(\d+)(?:\.(\d+))?')
    if (-not $m.Success) { return $null }
    $patch = if ($m.Groups[3].Success) { $m.Groups[3].Value } else { '0' }
    try { return [version]('{0}.{1}.{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $patch) } catch { return $null }
}

function Test-VersionAtLeast($Actual, $Minimum) {
    if ($null -eq $Actual) { return $false }
    return ([version]$Actual) -ge ([version]$Minimum)
}

# OneDrive, Dropbox and similar folders can leave node_modules half-written, so eleVADR is copied out of them.
function Test-CloudSyncedPath([string]$Path) {
    if (-not $Path) { return $false }
    if ($Path -match '(?i)[\\/](OneDrive|Dropbox|Google Drive|GoogleDrive|iCloudDrive|Box)([ \-\\/]|$)') { return $true }
    foreach ($name in 'OneDrive', 'OneDriveCommercial', 'OneDriveConsumer') {
        $root = [Environment]::GetEnvironmentVariable($name)
        if ($root -and $Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# ----------------------------------------------------------------------------------------------
# What is installed?
# ----------------------------------------------------------------------------------------------
function Get-PythonStatus {
    # The Microsoft Store "python" stub prints a message and fails; that is treated as missing.
    $r = Invoke-Native 'python' @('-c', "import sys; print('%d.%d.%d' % sys.version_info[:3])")
    $v = if ($r.ExitCode -eq 0) { ConvertTo-VersionOrNull $r.Output } else { $null }
    return [pscustomobject]@{ Version = $v; Ok = (Test-VersionAtLeast $v $script:MinPython) }
}

function Get-NodeStatus {
    $r = Invoke-Native 'node' @('--version')
    $v = if ($r.ExitCode -eq 0) { ConvertTo-VersionOrNull $r.Output } else { $null }
    $ok = ($null -ne $v) -and ($v.Major -eq $script:NodeMajor) -and (Test-VersionAtLeast $v $script:MinNode)
    return [pscustomobject]@{ Version = $v; Ok = $ok; TooNew = ($null -ne $v -and $v.Major -gt $script:NodeMajor) }
}

function Get-DockerStatus {
    $cli = Invoke-Native 'docker' @('--version')
    $installed = ($cli.ExitCode -eq 0)
    $running = $false
    if ($installed) { $running = ((Invoke-Native 'docker' @('info')).ExitCode -eq 0) }
    return [pscustomobject]@{ Installed = $installed; Running = $running }
}

function Get-MissingComponents {
    $missing = New-Object System.Collections.Generic.List[string]
    $py = Get-PythonStatus
    $node = Get-NodeStatus
    $docker = Get-DockerStatus
    if ($py.Ok) { Write-Ok "Python $($py.Version)" } else { Write-Warn 'Python 3.12 or newer is missing'; $missing.Add('python') }
    if ($node.Ok) { Write-Ok "Node.js $($node.Version)" }
    elseif ($node.TooNew) {
        Stop-Setup ("Node.js $($node.Version) is installed, but eleVADR needs the Node 22 line (22.22.3 or newer; 23 and later are rejected). " +
                    "Uninstall Node.js in Settings > Apps, then run this script again.")
    } else { Write-Warn 'Node.js 22 (22.22.3 or newer) is missing'; $missing.Add('node') }
    if ($docker.Installed) { Write-Ok 'Docker Desktop is installed' } else { Write-Warn 'Docker Desktop is missing'; $missing.Add('docker') }
    # Callers wrap the result in @() so zero, one or many items all behave as arrays.
    return $missing.ToArray()
}

# ----------------------------------------------------------------------------------------------
# Installers (run with administrator rights)
# ----------------------------------------------------------------------------------------------
function Get-FileSha256([string]$Path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }

function Save-Download([string]$Url, [string]$Path) {
    Write-Info "Downloading $Url"
    $oldProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path
    } catch {
        if (Test-TrustFailure $_.Exception.Message) { Stop-Setup ("Could not download ${Url}: the certificate was not trusted.`n  " + (Get-TrustAdvice)) }
        throw
    } finally { $ProgressPreference = $oldProgress }
}

function Get-NodeInstallerInfo {
    $index = Invoke-RestMethod -UseBasicParsing -Uri 'https://nodejs.org/dist/index.json'
    $best = $index |
        Where-Object { $_.version -like 'v22.*' -and ($_.files -contains 'win-x64-msi') } |
        Sort-Object { [version]($_.version.TrimStart('v')) } -Descending |
        Select-Object -First 1
    if (-not $best) { Stop-Setup 'Could not find a Node.js 22 installer on nodejs.org.' }
    $ver = [string]$best.version
    if (-not (Test-VersionAtLeast (ConvertTo-VersionOrNull $ver) $script:MinNode)) {
        Stop-Setup "The newest Node.js 22 release found ($ver) is older than the required $($script:MinNode)."
    }
    return [pscustomobject]@{
        Version = $ver
        Url = "https://nodejs.org/dist/$ver/node-$ver-x64.msi"
        SumsUrl = "https://nodejs.org/dist/$ver/SHASUMS256.txt"
        FileName = "node-$ver-x64.msi"
    }
}

# SHASUMS256.txt lines look like: <64 hex characters>  <file name>
function Get-ExpectedSha256([string]$SumsText, [string]$FileName) {
    foreach ($line in ($SumsText -split "`r?`n")) {
        $m = [regex]::Match($line.Trim(), '^([0-9a-fA-F]{64})\s+\*?(.+)$')
        if ($m.Success -and $m.Groups[2].Value.Trim() -eq $FileName) { return $m.Groups[1].Value.ToLowerInvariant() }
    }
    Stop-Setup 'Could not find the installer checksum.'
}

function Install-NodeJs {
    $info = Get-NodeInstallerInfo
    Write-Info "Installing Node.js $($info.Version)"
    $msi = Join-Path $env:TEMP $info.FileName
    Save-Download $info.Url $msi
    $sums = (Invoke-WebRequest -UseBasicParsing -Uri $info.SumsUrl).Content
    $expected = Get-ExpectedSha256 -SumsText $sums -FileName $info.FileName
    if ((Get-FileSha256 $msi) -ne $expected) { Stop-Setup 'The downloaded Node.js installer failed its checksum check.' }
    $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart') -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Stop-Setup "The Node.js installer failed (exit code $($p.ExitCode))." }
    Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
}

function Test-Winget { return [bool](Get-Command winget -ErrorAction SilentlyContinue) }

function Install-PythonRuntime {
    if (Test-Winget) {
        Write-Info 'Installing Python 3.12 with winget'
        $r = Invoke-Native 'winget' @('install', '-e', '--id', 'Python.Python.3.12', '--scope', 'machine', '--silent',
                                       '--accept-package-agreements', '--accept-source-agreements')
        if ($r.ExitCode -eq 0) { return }
        Write-Warn "winget could not install Python (exit code $($r.ExitCode)); trying a direct download instead."
        if (Test-TrustFailure $r.ExitCode) { Write-Warn 'That exit code means a certificate problem; if the direct download fails the same way, see the advice it prints.' }
    }
    $exe = Join-Path $env:TEMP 'python-3.12.10-amd64.exe'
    Save-Download $script:PythonFallbackUrl $exe
    if ((Get-FileSha256 $exe) -ne $script:PythonFallbackSha256) { Stop-Setup 'The downloaded Python installer failed its checksum check.' }
    $p = Start-Process -FilePath $exe -ArgumentList @('/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_launcher=0') -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Stop-Setup "The Python installer failed (exit code $($p.ExitCode))." }
    Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
}

function Install-DockerDesktop([string]$User) {
    $wingetOk = $false
    if (Test-Winget) {
        Write-Info 'Installing Docker Desktop with winget (this can take several minutes)'
        $r = Invoke-Native 'winget' @('install', '-e', '--id', 'Docker.DockerDesktop', '--silent',
                                       '--accept-package-agreements', '--accept-source-agreements')
        if ($r.ExitCode -ne 0) { Write-Warn "winget could not install Docker Desktop (exit code $($r.ExitCode)); trying a direct download instead." }
        else { $wingetOk = $true }
    }
    if (-not $wingetOk) {
        $exe = Join-Path $env:TEMP 'Docker Desktop Installer.exe'
        Save-Download $script:DockerInstallerUrl $exe
        $p = Start-Process -FilePath $exe -ArgumentList @('install', '--quiet', '--accept-license') -Wait -PassThru
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Stop-Setup "The Docker Desktop installer failed (exit code $($p.ExitCode))." }
        Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
    }
    # Docker Desktop only lets members of docker-users use it. The installer adds the account that ran it,
    # which may not be the person using this computer.
    if ($User) {
        try { Add-LocalGroupMember -Group 'docker-users' -Member $User -ErrorAction Stop }
        catch { Write-Info "(docker-users: $($_.Exception.Message))" }
    }
}

function Invoke-ElevatedInstall([string[]]$Components) {
    $userName = "$env:USERDOMAIN\$env:USERNAME"
    if (Test-IsAdmin) {
        Invoke-InstallComponents -Components $Components -User $userName
        return
    }
    Write-Info 'Windows will ask for permission to install software. Click Yes.'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
                 '-ElevatedInstall', '-Install', ($Components -join ','), '-ForUser', "`"$userName`"")
    if ($AcceptDockerLicense) { $argList += '-AcceptDockerLicense' }
    try {
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait -PassThru
    } catch {
        Stop-Setup 'The permission prompt was cancelled, so nothing could be installed. Run this again and click Yes, or ask your IT team to install Python 3.12, Node.js 22 and Docker Desktop.'
    }
    if ($p.ExitCode -ne 0) { Stop-Setup "The installation step failed (exit code $($p.ExitCode)). See the log for details: $script:LogPath" }
}

function Invoke-InstallComponents([string[]]$Components, [string]$User) {
    if ($Components -contains 'python') { Write-Step 'Installing Python'; Install-PythonRuntime }
    if ($Components -contains 'node') { Write-Step 'Installing Node.js'; Install-NodeJs }
    if ($Components -contains 'docker') { Write-Step 'Installing Docker Desktop'; Install-DockerDesktop -User $User }
}

# ----------------------------------------------------------------------------------------------
# Docker engine
# ----------------------------------------------------------------------------------------------
function Start-DockerDesktopApp {
    $exe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $false }
    Start-Process -FilePath $exe | Out-Null
    return $true
}

function Wait-DockerEngine([int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $tick = 0
    while ((Get-Date) -lt $deadline) {
        if ((Invoke-Native 'docker' @('info')).ExitCode -eq 0) { return $true }
        Start-Sleep -Seconds 3
        $tick++
        if (($tick % 5) -eq 0) { Write-Info 'Still waiting for Docker Desktop to start...' }
    }
    return $false
}

function Confirm-DockerRunning([bool]$JustInstalled) {
    if ((Invoke-Native 'docker' @('info')).ExitCode -eq 0) { Write-Ok 'Docker engine is running'; return }
    Write-Info 'Starting Docker Desktop. If a window asks you to accept an agreement, accept it.'
    if (-not (Start-DockerDesktopApp)) { Stop-Setup 'Docker Desktop is installed but could not be found to start. Open it from the Start menu, wait until it says "Engine running", then run this script again.' }
    if (Wait-DockerEngine -TimeoutSeconds $script:DockerWaitSeconds) { Write-Ok 'Docker engine is running'; return }
    $hint = 'Docker Desktop did not become ready. Open Docker Desktop from the Start menu, accept its agreement and wait until it says "Engine running".'
    if ($JustInstalled) { $hint += ' If it asks you to restart the computer, restart, then run this script again.' }
    $hint += ' If it reports a permissions problem, sign out of Windows and back in, then run this script again.'
    Stop-Setup $hint
}

# ----------------------------------------------------------------------------------------------
# eleVADR steps
# ----------------------------------------------------------------------------------------------
function Resolve-ProjectFolder([string]$Source) {
    if (-not (Test-Path -LiteralPath (Join-Path $Source 'first_run_elevadr.bat'))) {
        Stop-Setup "This script must be inside the eleVADR folder (next to first_run_elevadr.bat). It is in: $Source"
    }
    if ($InPlace -or -not (Test-CloudSyncedPath $Source)) { return $Source }

    Write-Warn "eleVADR is in a cloud-synced folder ($Source). Syncing can break the install, and it would upload secrets and captures."
    $target = $InstallRoot
    if (Test-Path -LiteralPath (Join-Path $target 'first_run_elevadr.bat')) {
        Write-Info "Found an existing copy at $target and will use it as it is."
        return $target
    }
    if ((Test-Path -LiteralPath $target) -and (Get-ChildItem -LiteralPath $target -Force | Select-Object -First 1)) {
        Stop-Setup "$target already exists and is not an eleVADR folder. Use -InstallRoot to choose another location."
    }
    Confirm-Step "Copy eleVADR to $target" @(
        "Copy the eleVADR files from $Source",
        'Leave out secrets, saved reports and captures, and caches',
        'Continue the setup from the copy; the original stays where it is')
    Write-Info "Copying eleVADR to $target (leaving out secrets, saved data and caches)"
    $null = New-Item -ItemType Directory -Path $target -Force
    $r = Invoke-Native 'robocopy' @($Source, $target, '/E', '/XD', 'node_modules', '.git', '__pycache__', '.pytest_cache', 'storage', 'backups',
                                    '/XF', '.elevadr-platform.env', 'eleVADR_latest.zip.tmp', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
    if ($r.ExitCode -ge 8) { Stop-Setup "Copying to $target failed (robocopy exit code $($r.ExitCode))." }
    Write-Ok "Copied to $target"
    return $target
}

# A secrets file from another computer will not match this computer's database, so it is removed and regenerated.
function Remove-StaleSecrets([string]$Project) {
    $envFile = Join-Path $Project '.elevadr-platform.env'
    if (-not (Test-Path -LiteralPath $envFile)) { return }
    $volume = Invoke-Native 'docker' @('volume', 'inspect', $script:DockerVolume)
    if ($volume.ExitCode -eq 0) { Write-Info 'Existing eleVADR database found; keeping its settings.'; return }
    Confirm-Step 'Remove the old secrets file' @(
        "Delete $envFile",
        'It holds passwords and keys from another computer and does not match this one',
        'A fresh one is created in the setup step; no saved analysis data is touched')
    Remove-Item -LiteralPath $envFile -Force
    Write-Warn 'Removed a secrets file left over from another computer; a fresh one will be created.'
}

# Lets pip, npm and uv (which bring their own certificate lists) trust the Windows certificate store too, so a network that
# signs secure traffic with its own certificate works once that certificate is installed on the computer.
function Set-SystemCertificateOptions {
    $env:UV_NATIVE_TLS = '1'
    $env:UV_SYSTEM_CERTS = '1'
    if (($env:NODE_OPTIONS -split '\s+') -notcontains '--use-system-ca') {
        $env:NODE_OPTIONS = (@($env:NODE_OPTIONS, '--use-system-ca') | Where-Object { $_ }) -join ' '
    }
    # pip can use the system store from 24.2 on; older versions reject the option, so only set it when it is supported.
    if (-not $env:PIP_USE_FEATURE) {
        $r = Invoke-Native 'python' @('-m', 'pip', '--version')
        $v = ConvertTo-VersionOrNull ([regex]::Match([string]$r.Output, 'pip (\d+\.\d+)').Groups[1].Value)
        if ($r.ExitCode -eq 0 -and $v -and $v -ge [version]'24.2') { $env:PIP_USE_FEATURE = 'truststore' }
    }
}

function Invoke-Bat([string]$Project, [string]$Name) {
    Set-SystemCertificateOptions
    Push-Location -LiteralPath $Project
    try {
        & cmd.exe /c $Name
        return $LASTEXITCODE
    } finally { Pop-Location }
}

function Wait-Port([int]$Port, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(500) -and $client.Connected) { return $true }
        } catch { } finally { $client.Close() }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Confirm-DockerLicense {
    if ($AcceptDockerLicense) { return }
    Write-Host ''
    Write-Host '  Docker Desktop is needed and will be installed. It is subject to the Docker Subscription Service' -ForegroundColor Yellow
    Write-Host '  Agreement: free for personal use, education and small businesses, but larger organizations need' -ForegroundColor Yellow
    Write-Host '  a paid subscription. Check with your organization if you are unsure.' -ForegroundColor Yellow
    $answer = Read-Host '  Type Y to continue, or anything else to stop'
    if ($answer -notmatch '^(?i)y(es)?$') { Stop-Setup 'Stopped at your request. Nothing was installed.' }
}

# ----------------------------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------------------------
function Invoke-Main {
    if (-not (Test-IsWindowsHost)) { Stop-Setup 'This setup script only works on Windows.' }
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { Write-Warn 'ARM64 Windows has not been tested with this script.' }

    # Elevated child: install only what the parent asked for, then exit.
    if ($ElevatedInstall) {
        Invoke-InstallComponents -Components ($Install -split ',' | Where-Object { $_ }) -User $ForUser
        return
    }

    Write-Host ''
    Write-Host '  eleVADR automatic setup' -ForegroundColor Cyan
    Write-Host '  -----------------------' -ForegroundColor Cyan

    Write-Step 'Step 1 of 6: Checking this computer'
    Confirm-Step 'Check this computer' @(
        'Look for Python 3.12 or newer, Node.js 22 and Docker Desktop',
        'Nothing is installed or changed in this step')
    $missing = @(Get-MissingComponents)
    if ($SkipDocker) {
        Write-Warn 'Test mode (-SkipDocker): Docker Desktop is assumed to be installed and running, and is not checked.'
        $missing = @($missing | Where-Object { $_ -ne 'docker' })
    }
    if ($CheckOnly) {
        if ($missing.Count -eq 0) { Write-Info 'Everything needed is installed.' } else { Write-Info ('Missing: ' + ($missing -join ', ')) }
        return
    }

    $project = Resolve-ProjectFolder -Source $PSScriptRoot
    Write-Info "eleVADR folder: $project"

    Write-Step 'Step 2 of 6: Installing what is missing'
    $justInstalledDocker = $missing -contains 'docker'
    if ($missing.Count -eq 0) {
        Write-Ok 'Nothing to install'
    } else {
        $what = @()
        if ($missing -contains 'python') { $what += 'Install Python 3.12 (using winget, or python.org if winget is unavailable)' }
        if ($missing -contains 'node') { $what += 'Install Node.js 22 from nodejs.org (the download is checked against its published checksum)' }
        if ($missing -contains 'docker') { $what += 'Install Docker Desktop (can take several minutes and may ask for a restart)' }
        $what += 'Windows will show a permission prompt for this: click Yes'
        Confirm-Step 'Install what is missing' $what
        if ($justInstalledDocker) { Confirm-DockerLicense }
        Invoke-ElevatedInstall -Components $missing
        Update-SessionPath
        $still = @(Get-MissingComponents)
        if ($SkipDocker) { $still = @($still | Where-Object { $_ -ne 'docker' }) }
        if ($still.Count -gt 0) {
            Stop-Setup ('Still missing after installing: ' + ($still -join ', ') + '. Close this window, open the setup again, and if it keeps happening send the log: ' + $script:LogPath)
        }
    }

    if ($SkipDocker) {
        Write-Step 'Step 3 of 6: Starting Docker (skipped: test mode)'
        Write-Host ''
        Write-Host '  TEST MODE: everything that does not need Docker has been checked and installed.' -ForegroundColor Yellow
        Write-Host '  Stopping here, because first-run setup needs Docker (MongoDB database and the Zeek image).' -ForegroundColor Yellow
        Write-Host '  Run again without -SkipDocker on a machine where Docker Desktop works to test the rest.' -ForegroundColor Yellow
        return
    }
    Write-Step 'Step 3 of 6: Starting Docker'
    Confirm-Step 'Make sure Docker is running' @(
        'Start Docker Desktop if it is not already running',
        'Wait up to 5 minutes for it to be ready',
        'If a Docker window asks you to accept an agreement, accept it')
    Confirm-DockerRunning -JustInstalled $justInstalledDocker
    Remove-StaleSecrets -Project $project

    Write-Step 'Step 4 of 6: Setting up eleVADR (this takes several minutes)'
    Confirm-Step 'Set up eleVADR (first_run_elevadr.bat)' @(
        "Install eleVADR's Python packages, checked against fixed checksums",
        'Install the web interface packages (npm)',
        "Create this computer's secret keys and start the local database (MongoDB in Docker)",
        'Ask you to choose the administrator username and password',
        'Turn on sign-in and re-check everything')
    Write-Host ''
    Write-Host '  You will be asked to choose an administrator username and password.' -ForegroundColor Yellow
    Write-Host '  Press Enter to accept the username "admin". The password needs at least 12 characters.' -ForegroundColor Yellow
    Write-Host '  Letters do not show as you type. Write the password down.' -ForegroundColor Yellow
    Write-Host ''
    $code = Invoke-Bat -Project $project -Name 'first_run_elevadr.bat'
    if ($code -ne 0) { Stop-Setup 'Setup stopped. The last lines above say which step failed. Fix that, then run this script again; it picks up where it left off.' }

    Write-Step 'Step 5 of 6: Downloading the packet analyzer (Zeek)'
    Confirm-Step 'Download the Zeek packet analyzer' @(
        'Download the Zeek container image with Docker (can be large)',
        'If it fails, it is downloaded the first time you analyze a capture instead')
    $zeek = Invoke-Bat -Project $project -Name 'prepare_zeek_runtime.bat'
    if ($zeek -ne 0) { Write-Warn 'Could not pre-download Zeek. It will download the first time you analyze a capture.' } else { Write-Ok 'Zeek is ready' }

    if ($NoStart) { Write-Step 'Done (not started, as requested)'; return }

    Write-Step 'Step 6 of 6: Starting eleVADR'
    Confirm-Step 'Start eleVADR' @(
        'Open two black windows ("eleVADR backend" and "eleVADR frontend"); leave them open',
        'Wait until the app answers',
        'Open http://127.0.0.1:5173/ in your browser')
    $start = Invoke-Bat -Project $project -Name 'start_elevadr.bat'
    if ($start -ne 0) { Stop-Setup 'eleVADR did not start. Read the messages above.' }
    Write-Info 'Waiting for eleVADR to come up...'
    $backendUp = Wait-Port -Port 8765 -TimeoutSeconds 120
    $frontendUp = Wait-Port -Port 5173 -TimeoutSeconds 120
    if (-not ($backendUp -and $frontendUp)) {
        Stop-Setup 'eleVADR started but is not answering yet. Look at the two black windows titled "eleVADR backend" and "eleVADR frontend" for errors.'
    }
    Write-Ok 'eleVADR is running'
    if (-not $NoBrowser) { Start-Process 'http://127.0.0.1:5173/' | Out-Null }

    Write-Host ''
    Write-Host '  ALL DONE' -ForegroundColor Green
    Write-Host '  Open:   http://127.0.0.1:5173/   (it should open by itself)' -ForegroundColor Green
    Write-Host '  Sign in with the administrator username and password you just chose.' -ForegroundColor Green
    Write-Host '  Leave the two black eleVADR windows open while you use the app.' -ForegroundColor Green
    Write-Host '  To stop it later, double-click stop_elevadr.bat in the eleVADR folder.' -ForegroundColor Green
}

# When dot-sourced (for testing) only the functions are defined.
if ($MyInvocation.InvocationName -ne '.') {
    $script:LogPath = Join-Path ([IO.Path]::GetTempPath()) ('eleVADR-setup-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $transcribing = $false
    try { Start-Transcript -Path $script:LogPath -Append | Out-Null; $transcribing = $true } catch { }
    $exitCode = 0
    try {
        Invoke-Main
    } catch {
        $exitCode = 1
        Write-Host ''
        Write-Host '  SETUP STOPPED' -ForegroundColor Red
        Write-Host ('  ' + $_.Exception.Message) -ForegroundColor Red
        if ((Test-TrustFailure $_.Exception.Message) -and $_.Exception.Message -notmatch 'certificate was not trusted') {
            Write-Host ('  ' + (Get-TrustAdvice)) -ForegroundColor Yellow
        }
        Write-Host "  Log file: $script:LogPath" -ForegroundColor Red
        if ($ElevatedInstall) { Read-Host '  Press Enter to close this window' | Out-Null }
    } finally {
        if ($transcribing) { try { Stop-Transcript | Out-Null } catch { } }
    }
    exit $exitCode
}
