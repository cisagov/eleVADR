$ErrorActionPreference = 'Stop'
$installScript = Join-Path $PSScriptRoot '../../../Install-eleVADR.ps1'
. $installScript   # dot-sourced: defines functions only
$pass = 0; $fail = 0
function Check([string]$Name, $Actual, $Expected) {
    if ("$Actual" -eq "$Expected") { $script:pass++; Write-Host "PASS  $Name" } else { $script:fail++; Write-Host "FAIL  $Name  (got '$Actual', expected '$Expected')" -ForegroundColor Red }
}
function Throws([string]$Name, [scriptblock]$Block, [string]$Like) {
    try { & $Block | Out-Null; $script:fail++; Write-Host "FAIL  $Name (did not throw)" -ForegroundColor Red }
    catch { if ($_.Exception.Message -like $Like) { $script:pass++; Write-Host "PASS  $Name" } else { $script:fail++; Write-Host "FAIL  $Name (message: $($_.Exception.Message))" -ForegroundColor Red } }
}

Write-Host '--- version parsing'
Check 'node v-prefix'      (ConvertTo-VersionOrNull 'v22.22.3') '22.22.3'
Check 'python banner'      (ConvertTo-VersionOrNull 'Python 3.12.10') '3.12.10'
Check 'two-part version'   (ConvertTo-VersionOrNull '3.12') '3.12.0'
Check 'store stub text'    (ConvertTo-VersionOrNull 'Python was not found; run without arguments to install from the Microsoft Store') ''
Check 'empty'              (ConvertTo-VersionOrNull '') ''
Check 'at least: equal'    (Test-VersionAtLeast ([version]'22.22.3') $script:MinNode) 'True'
Check 'at least: lower'    (Test-VersionAtLeast ([version]'22.22.2') $script:MinNode) 'False'
Check 'at least: null'     (Test-VersionAtLeast $null $script:MinNode) 'False'
Check 'python 3.11 rejected' (Test-VersionAtLeast ([version]'3.11.9') $script:MinPython) 'False'
Check 'python 3.13 accepted' (Test-VersionAtLeast ([version]'3.13.1') $script:MinPython) 'True'

Write-Host '--- cloud-synced path detection'
Check 'OneDrive business'  (Test-CloudSyncedPath 'C:\Users\BECKBR\OneDrive - Idaho National Laboratory\Desktop\eleVADR') 'True'
Check 'OneDrive plain'     (Test-CloudSyncedPath 'C:\Users\a\OneDrive\Desktop\eleVADR') 'True'
Check 'Dropbox'            (Test-CloudSyncedPath 'C:\Users\a\Dropbox\eleVADR') 'True'
Check 'Google Drive'       (Test-CloudSyncedPath 'D:\Google Drive\eleVADR') 'True'
Check 'plain C:\eleVADR'   (Test-CloudSyncedPath 'C:\eleVADR') 'False'
Check 'Downloads'          (Test-CloudSyncedPath 'C:\Users\a\Downloads\eleVADR') 'False'
Check 'OneDriveX lookalike not matched' (Test-CloudSyncedPath 'C:\tools\OneDriveSync2\x') 'False'
Check 'empty path'         (Test-CloudSyncedPath '') 'False'

Write-Host '--- step confirmation prompts'
$script:keys = @()
$script:keyReads = 0
function Read-StepKey { $script:keyReads++; $k = $script:keys[0]; $script:keys = @($script:keys | Select-Object -Skip 1); return $k }
function Confirm-Output([string]$Title, [string[]]$Details) { ($(Confirm-Step $Title $Details) *>&1 | Out-String) }
$script:keys = @("`r"); $out = Confirm-Output 'Do the thing' @('first detail', 'second detail')
Check 'shows the title'          ($out -like '*NEXT: Do the thing*') 'True'
Check 'shows every detail'       (($out -like '*- first detail*') -and ($out -like '*- second detail*')) 'True'
Check 'tells the user the keys'  ($out -like '*any key to continue, or Q to quit*') 'True'
Check 'waited for one key'       $script:keyReads 1
foreach ($k in @('x', ' ', 'y', "`r")) {
    $script:keys = @($k); $msg = ''
    try { Confirm-Step 'Anything' @() *>&1 | Out-Null } catch { $msg = $_.Exception.Message }
    Check "key '$($k.Trim())' continues"  $msg ''
}
foreach ($k in @('q', 'Q', 'quit', ' q')) {
    $script:keys = @($k); $msg = ''
    try { Confirm-Step 'Anything' @() *>&1 | Out-Null } catch { $msg = $_.Exception.Message }
    Check "'$k' quits with a friendly message" ($msg -like '*Stopped at your request*') 'True'
}
$Yes = [System.Management.Automation.SwitchParameter]$true
$script:keyReads = 0; $out = Confirm-Output 'Unattended step' @('still explained')
Check '-Yes: no key is waited for'   $script:keyReads 0
Check '-Yes: step is still described' ($out -like '*NEXT: Unattended step*still explained*') 'True'
Check '-Yes: no prompt text'         ($out -like '*any key*') 'False'
$Yes = [System.Management.Automation.SwitchParameter]$false

Write-Host '--- checksum line parsing'
$sums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  node-v22.1.0-x64.msi`r`nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB  node-v22.1.0-x86.msi`r`n"
Check 'picks the right file'  (Get-ExpectedSha256 $sums 'node-v22.1.0-x64.msi') ('a' * 64)
Check 'lowercases'            (Get-ExpectedSha256 $sums 'node-v22.1.0-x86.msi') ('b' * 64)
Throws 'missing file'  { Get-ExpectedSha256 $sums 'node-v22.1.0-arm64.msi' } '*checksum*'

if ($env:ELEVADR_TEST_NETWORK -eq '1') {
Write-Host '--- real nodejs.org lookup'
$info = Get-NodeInstallerInfo
Write-Host "      newest: $($info.Version)  $($info.Url)"
Check 'is a v22 release'      ($info.Version -like 'v22.*') 'True'
Check 'meets the minimum'     (Test-VersionAtLeast (ConvertTo-VersionOrNull $info.Version) $script:MinNode) 'True'
$realSums = (Invoke-WebRequest -UseBasicParsing -Uri $info.SumsUrl).Content
$sha = Get-ExpectedSha256 $realSums $info.FileName
Check 'real checksum is 64 hex' ($sha -match '^[0-9a-f]{64}$') 'True'
$head = Invoke-WebRequest -UseBasicParsing -Method Head -Uri $info.Url
Check 'msi URL exists'        ([int]$head.StatusCode) '200'
$py = Invoke-WebRequest -UseBasicParsing -Method Head -Uri $script:PythonFallbackUrl
Check 'python fallback URL exists' ([int]$py.StatusCode) '200'

} else { Write-Host '--- real nodejs.org lookup: skipped (set ELEVADR_TEST_NETWORK=1 to run)' }

Write-Host '--- component checks (mocked tools)'
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $true } }
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $false } }
function Get-NodeStatus { [pscustomobject]@{ Version = $null; Ok = $false; TooNew = $false } }
$m = @(Get-MissingComponents)
Check 'only node missing'     ($m -join ',') 'node'
function Get-PythonStatus { [pscustomobject]@{ Version = $null; Ok = $false } }
function Get-DockerStatus { [pscustomobject]@{ Installed = $false; Running = $false } }
$m = @(Get-MissingComponents)
Check 'all three missing'     ($m -join ',') 'python,node,docker'
Check 'count is 3'            $m.Count 3
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.1'; Ok = $true } }
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $true } }
function Get-NodeStatus { [pscustomobject]@{ Version = [version]'22.23.5'; Ok = $true; TooNew = $false } }
$m = @(Get-MissingComponents)
Check 'nothing missing: count is 0 (not 1)' $m.Count 0
function Get-NodeStatus { [pscustomobject]@{ Version = [version]'24.1.0'; Ok = $false; TooNew = $true } }
Throws 'Node too new stops with advice' { Get-MissingComponents } '*Uninstall Node.js*'

Write-Host '--- project folder resolution'
$base = Join-Path ([IO.Path]::GetTempPath()) ('evtest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$base/plain" | Out-Null; Set-Content "$base/plain/first_run_elevadr.bat" 'x'
Check 'plain folder used in place'  (Resolve-ProjectFolder -Source "$base/plain") "$base/plain"
New-Item -ItemType Directory -Path "$base/empty" | Out-Null
Throws 'folder without first_run is rejected' { Resolve-ProjectFolder -Source "$base/empty" } '*next to first_run_elevadr.bat*'
New-Item -ItemType Directory -Path "$base/OneDrive/proj" -Force | Out-Null; Set-Content "$base/OneDrive/proj/first_run_elevadr.bat" 'x'
$script:InstallRoot = "$base/existing-target"; New-Item -ItemType Directory -Path $script:InstallRoot | Out-Null; Set-Content "$script:InstallRoot/first_run_elevadr.bat" 'y'
Check 'synced folder reuses an existing copy' (Resolve-ProjectFolder -Source "$base/OneDrive/proj") $script:InstallRoot
$script:InstallRoot = "$base/other"; New-Item -ItemType Directory -Path $script:InstallRoot | Out-Null; Set-Content "$script:InstallRoot/unrelated.txt" 'z'
Throws 'refuses to overwrite an unrelated folder' { Resolve-ProjectFolder -Source "$base/OneDrive/proj" } '*not an eleVADR folder*'
$script:InPlace = [System.Management.Automation.SwitchParameter]$true
Check '-InPlace skips the copy'  (Resolve-ProjectFolder -Source "$base/OneDrive/proj") "$base/OneDrive/proj"
$script:InPlace = [System.Management.Automation.SwitchParameter]$false

Write-Host '--- stale secrets handling'
$script:confirmedTitle = ''
function Confirm-Step { param($Title, $Details) $script:confirmedTitle = $Title }
$proj = "$base/secrets"; New-Item -ItemType Directory -Path $proj | Out-Null
Set-Content "$proj/.elevadr-platform.env" 'SECRET=1'
function Invoke-Native { param($File, $Arguments) [pscustomobject]@{ ExitCode = 1; Output = 'no such volume' } }
Remove-StaleSecrets -Project $proj
Check 'no volume -> old secrets removed' (Test-Path "$proj/.elevadr-platform.env") 'False'
Check 'asked before deleting'  $script:confirmedTitle 'Remove the old secrets file'
$script:confirmedTitle = ''
Set-Content "$proj/.elevadr-platform.env" 'SECRET=1'
function Invoke-Native { param($File, $Arguments) [pscustomobject]@{ ExitCode = 0; Output = 'ok' } }
Remove-StaleSecrets -Project $proj
Check 'volume exists -> secrets kept' (Test-Path "$proj/.elevadr-platform.env") 'True'
Check 'no question when nothing is deleted' $script:confirmedTitle ''
Remove-StaleSecrets -Project "$base/none"   # no env file: must not throw
Check 'no env file: no error' 'ok' 'ok'

Write-Host '--- port waiting'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $listener.Start()
$port = $listener.LocalEndpoint.Port
Check 'open port detected' (Wait-Port -Port $port -TimeoutSeconds 3) 'True'
$listener.Stop()
$sw = [Diagnostics.Stopwatch]::StartNew()
Check 'closed port times out' (Wait-Port -Port $port -TimeoutSeconds 2) 'False'
Check 'timeout is respected (2-5 s)' (($sw.Elapsed.TotalSeconds -ge 1.9) -and ($sw.Elapsed.TotalSeconds -lt 6)) 'True'

Write-Host '--- certificate trust'
Check 'ssl trust error is recognised'     (Test-TrustFailure 'The underlying connection was closed: Could not establish trust relationship for the SSL/TLS secure channel.') 'True'
Check 'winget invalid-CA code recognised' (Test-TrustFailure -2147012851) 'True'
Check 'uv error is recognised'            (Test-TrustFailure 'invalid peer certificate: UnknownIssuer') 'True'
Check 'a 404 is not a trust failure'      (Test-TrustFailure 'The remote server returned an error: (404) Not Found.') 'False'
Check 'an ordinary exit code is not'      (Test-TrustFailure 1603) 'False'
Check 'null is not'                       (Test-TrustFailure $null) 'False'
$advice = Get-TrustAdvice
Check 'advice names the certutil command' ($advice -match 'certutil -addstore -f Root') 'True'
Check 'advice says checking is never off' ($advice -match 'never turns certificate checking off') 'True'
function Save-DownloadProbe { try { Save-Download 'https://invalid.example/x.exe' (Join-Path ([IO.Path]::GetTempPath()) 'never.exe') } catch { return $_.Exception.Message } }
function Invoke-WebRequest { throw [System.Net.WebException]::new('Could not establish trust relationship for the SSL/TLS secure channel.') }
$msg = Save-DownloadProbe
Check 'a trust failure on download says so and what to do' (($msg -match 'certificate was not trusted') -and ($msg -match 'certutil')) 'True'
function Invoke-WebRequest { throw [System.Net.WebException]::new('The remote name could not be resolved') }
Check 'other download failures keep their own message' ((Save-DownloadProbe) -match 'remote name could not be resolved') 'True'
Remove-Item function:Invoke-WebRequest

Write-Host '--- system certificate store for pip, npm and uv'
$saved = @{ NODE = $env:NODE_OPTIONS; PIP = $env:PIP_USE_FEATURE; UVN = $env:UV_NATIVE_TLS; UVS = $env:UV_SYSTEM_CERTS }
$env:NODE_OPTIONS = $null; $env:PIP_USE_FEATURE = $null
function Invoke-Native { param([string]$File, [string[]]$Arguments = @()) [pscustomobject]@{ ExitCode = 0; Output = 'pip 25.0.1 from C:\\x (python 3.12)' } }
Set-SystemCertificateOptions
Check 'uv uses the system store'         "$env:UV_NATIVE_TLS$env:UV_SYSTEM_CERTS" '11'
Check 'node uses the system store'       $env:NODE_OPTIONS '--use-system-ca'
Check 'a new enough pip uses truststore' $env:PIP_USE_FEATURE 'truststore'
Set-SystemCertificateOptions
Check 'node option is not repeated'      $env:NODE_OPTIONS '--use-system-ca'
$env:NODE_OPTIONS = '--max-old-space-size=4096'; Set-SystemCertificateOptions
Check 'existing node options are kept'   $env:NODE_OPTIONS '--max-old-space-size=4096 --use-system-ca'
$env:PIP_USE_FEATURE = $null
function Invoke-Native { param([string]$File, [string[]]$Arguments = @()) [pscustomobject]@{ ExitCode = 0; Output = 'pip 23.2.1 from C:\\x (python 3.12)' } }
Set-SystemCertificateOptions
Check 'an old pip is left alone (it would reject the option)' "$env:PIP_USE_FEATURE" ''
$env:PIP_USE_FEATURE = 'fast-deps'
Set-SystemCertificateOptions
Check "the user's own pip feature choice is kept" $env:PIP_USE_FEATURE 'fast-deps'
$env:NODE_OPTIONS = $saved.NODE; $env:PIP_USE_FEATURE = $saved.PIP; $env:UV_NATIVE_TLS = $saved.UVN; $env:UV_SYSTEM_CERTS = $saved.UVS
Remove-Item function:Invoke-Native

Write-Host ''
Write-Host "RESULT: $pass passed, $fail failed"
exit ($(if ($fail -eq 0) { 0 } else { 1 }))
