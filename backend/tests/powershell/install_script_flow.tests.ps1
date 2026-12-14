$ErrorActionPreference = 'Stop'
$installScript = Join-Path $PSScriptRoot '../../../Install-eleVADR.ps1'
. $installScript -NoBrowser
$pass = 0; $fail = 0
function Check([string]$Name, $Actual, $Expected) {
    if ("$Actual" -eq "$Expected") { $script:pass++; Write-Host "PASS  $Name" } else { $script:fail++; Write-Host "FAIL  $Name  (got '$Actual', expected '$Expected')" -ForegroundColor Red }
}
function RunMain { try { Invoke-Main *>&1 | Out-Null; return 'OK' } catch { return $_.Exception.Message } }

# Baseline mocks: everything installed, everything works.
$script:calls = New-Object System.Collections.Generic.List[string]
function Test-IsWindowsHost { $true }
function Resolve-ProjectFolder { param($Source) 'C:\eleVADR' }
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $true } }
function Get-NodeStatus { [pscustomobject]@{ Version = [version]'22.23.5'; Ok = $true; TooNew = $false } }
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $true } }
function Confirm-DockerRunning { param($JustInstalled) $script:calls.Add("docker-check:$JustInstalled") }
function Remove-StaleSecrets { param($Project) $script:calls.Add('stale-secrets') }
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); return 0 }
function Wait-Port { param($Port, $TimeoutSeconds) $true }
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate:' + ($Components -join '+')) }
function Update-SessionPath { }
function Confirm-Step { param($Title, $Details) $script:calls.Add("prompt:$Title") }

Write-Host '--- A: everything installed'
$script:calls.Clear(); $r = RunMain
Check 'completes'            $r 'OK'
Check 'every step is announced before it runs' ($script:calls -join ' | ') ('prompt:Check this computer | prompt:Make sure Docker is running | docker-check:False | stale-secrets | ' +
    'prompt:Set up eleVADR (first_run_elevadr.bat) | bat:first_run_elevadr.bat | prompt:Download the Zeek packet analyzer | bat:prepare_zeek_runtime.bat | ' +
    'prompt:Start eleVADR | bat:start_elevadr.bat')

Write-Host '--- B: first_run fails'
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); if ($Name -eq 'first_run_elevadr.bat') { return 1 } return 0 }
$script:calls.Clear(); $r = RunMain
Check 'stops with advice'    ($r -like '*Setup stopped*run this script again*') 'True'
Check 'never starts the app' (($script:calls -join ' ') -like '*start_elevadr*') 'False'

Write-Host '--- C: Zeek pre-pull fails (non-fatal)'
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); if ($Name -eq 'prepare_zeek_runtime.bat') { return 1 } return 0 }
$script:calls.Clear(); $r = RunMain
Check 'still completes'      $r 'OK'
Check 'still starts the app' (($script:calls -join ' ') -like '*bat:start_elevadr.bat*') 'True'

Write-Host '--- D: app does not come up'
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); return 0 }
function Wait-Port { param($Port, $TimeoutSeconds) $false }
$r = RunMain
Check 'explains where to look' ($r -like '*eleVADR backend*eleVADR frontend*') 'True'
function Wait-Port { param($Port, $TimeoutSeconds) $true }

Write-Host '--- E: start fails'
function Invoke-Bat { param($Project, $Name) if ($Name -eq 'start_elevadr.bat') { return 1 } return 0 }
$r = RunMain
Check 'reports start failure' ($r -like '*did not start*') 'True'
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); return 0 }

Write-Host '--- F: -NoStart'
$NoStart = [System.Management.Automation.SwitchParameter]$true
$script:calls.Clear(); $r = RunMain
Check 'completes'            $r 'OK'
Check 'does not start'       (($script:calls -join ' ') -like '*start_elevadr*') 'False'
$NoStart = [System.Management.Automation.SwitchParameter]$false

Write-Host '--- G: -CheckOnly changes nothing'
$CheckOnly = [System.Management.Automation.SwitchParameter]$true
function Get-PythonStatus { [pscustomobject]@{ Version = $null; Ok = $false } }
$script:calls.Clear(); $r = RunMain
Check 'completes'            $r 'OK'
Check 'only the check is announced, nothing else runs' ($script:calls -join ' | ') 'prompt:Check this computer'
$CheckOnly = [System.Management.Automation.SwitchParameter]$false

Write-Host '--- H: missing components get installed, then re-checked'
$script:state = 'missing'
function Get-PythonStatus { if ($script:state -eq 'missing') { [pscustomobject]@{ Version = $null; Ok = $false } } else { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $true } } }
function Get-NodeStatus { if ($script:state -eq 'missing') { [pscustomobject]@{ Version = $null; Ok = $false; TooNew = $false } } else { [pscustomobject]@{ Version = [version]'22.23.5'; Ok = $true; TooNew = $false } } }
function Get-DockerStatus { if ($script:state -eq 'missing') { [pscustomobject]@{ Installed = $false; Running = $false } } else { [pscustomobject]@{ Installed = $true; Running = $true } } }
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate:' + ($Components -join '+')); $script:state = 'installed' }
$AcceptDockerLicense = [System.Management.Automation.SwitchParameter]$true
$script:calls.Clear(); $r = RunMain
Check 'completes'            $r 'OK'
Check 'installs all three'   (($script:calls | Where-Object { $_ -like 'elevate:*' }) -join '') 'elevate:python+node+docker'
Check 'Docker told it was just installed' (($script:calls -join ' ') -like '*docker-check:True*') 'True'
$iPrompt = [array]::IndexOf($script:calls.ToArray(), 'prompt:Install what is missing')
$iElevate = [array]::IndexOf($script:calls.ToArray(), 'elevate:python+node+docker')
Check 'install is announced before it happens' (($iPrompt -ge 0) -and ($iPrompt -lt $iElevate)) 'True'

Write-Host '--- I: install did not take effect'
$script:state = 'missing'
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate-noop') }
$r = RunMain
Check 'names what is still missing' ($r -like '*Still missing after installing: python, node, docker*') 'True'

Write-Host '--- J: Docker license question'
$AcceptDockerLicense = [System.Management.Automation.SwitchParameter]$false
$script:state = 'missing'
function Read-Host { param($Prompt) 'n' }
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate-should-not-run') }
$script:calls.Clear(); $r = RunMain
Check 'declining stops cleanly' ($r -like '*Nothing was installed*') 'True'
Check 'nothing installed'       (($script:calls -join ' ') -like '*elevate*') 'False'
function Read-Host { param($Prompt) 'Y' }
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate:' + ($Components -join '+')); $script:state = 'installed' }
$script:state = 'missing'; $script:calls.Clear(); $r = RunMain
Check 'answering Y continues'   $r 'OK'
# docker already present: no license question even without -AcceptDockerLicense
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $true } }
$script:asked = $false
function Read-Host { param($Prompt) $script:asked = $true; 'Y' }
$script:state = 'missing'; $r = RunMain
Check 'no license question when Docker is present' $script:asked 'False'

Write-Host '--- quitting at a prompt stops everything after it'
$script:state = 'installed'
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $true } }
function Get-NodeStatus { [pscustomobject]@{ Version = [version]'22.23.5'; Ok = $true; TooNew = $false } }
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $true } }
function Confirm-Step { param($Title, $Details) $script:calls.Add("prompt:$Title"); if ($Title -like 'Set up eleVADR*') { Stop-Setup 'Stopped at your request.' } }
$script:calls.Clear(); $r = RunMain
Check 'quit is reported'            ($r -like '*Stopped at your request*') 'True'
Check 'earlier steps did run'       (($script:calls -join ' ') -like '*stale-secrets*') 'True'
Check 'quit step and later steps did not run' (($script:calls -join ' ') -match 'bat:') 'False'
function Confirm-Step { param($Title, $Details) $script:calls.Add("prompt:$Title"); if ($Title -like 'Check this computer') { Stop-Setup 'Stopped at your request.' } }
$script:calls.Clear(); $r = RunMain
Check 'quitting the very first prompt does nothing at all' ($script:calls -join ' ') 'prompt:Check this computer'
function Confirm-Step { param($Title, $Details) $script:calls.Add("prompt:$Title") }

Write-Host '--- K: elevation hand-off'
. $installScript -NoBrowser   # restore real Invoke-ElevatedInstall
function Invoke-InstallComponents { param($Components, $User) $script:installed = ($Components -join '+') + "@$User" }
function Test-IsAdmin { $true }
$script:installed = ''; Invoke-ElevatedInstall -Components @('node')
Check 'already admin: installs directly' ($script:installed -like 'node@*') 'True'
function Test-IsAdmin { $false }
function Start-Process { param($FilePath, $ArgumentList, [switch]$Verb, $Wait, $PassThru) throw 'The operation was canceled by the user' }
$msg = ''; try { Invoke-ElevatedInstall -Components @('node') } catch { $msg = $_.Exception.Message }
Check 'UAC cancelled -> friendly message' ($msg -like '*permission prompt was cancelled*') 'True'
$script:captured = $null
function Start-Process { param($FilePath, $ArgumentList, $Verb, [switch]$Wait, [switch]$PassThru) $script:captured = [pscustomobject]@{ File = $FilePath; Args = ($ArgumentList -join ' '); Verb = $Verb }; [pscustomobject]@{ ExitCode = 0 } }
Invoke-ElevatedInstall -Components @('python','docker')
Check 'relaunches powershell as admin' ($script:captured.File -eq 'powershell.exe' -and $script:captured.Verb -eq 'RunAs') 'True'
Check 'passes components'     ($script:captured.Args -like '*-Install python,docker*') 'True'
Check 'passes the user'       ($script:captured.Args -like '*-ForUser*') 'True'
Check 'uses -File with bypass' ($script:captured.Args -like '*-ExecutionPolicy Bypass*-File*') 'True'
function Start-Process { param($FilePath, $ArgumentList, $Verb, [switch]$Wait, [switch]$PassThru) [pscustomobject]@{ ExitCode = 5 } }
$msg = ''; try { Invoke-ElevatedInstall -Components @('node') } catch { $msg = $_.Exception.Message }
Check 'child failure reported' ($msg -like '*installation step failed (exit code 5)*') 'True'

Write-Host '--- L: Docker engine start-up'
. $installScript -NoBrowser
$script:DockerWaitSeconds = 1
function Invoke-Native { param($File, $Arguments) [pscustomobject]@{ ExitCode = 0; Output = '' } }
$msg = ''; try { Confirm-DockerRunning -JustInstalled $false } catch { $msg = $_.Exception.Message }
Check 'already running: nothing to do' $msg ''
function Invoke-Native { param($File, $Arguments) [pscustomobject]@{ ExitCode = 1; Output = 'not running' } }
function Start-DockerDesktopApp { $false }
$msg = ''; try { Confirm-DockerRunning -JustInstalled $false } catch { $msg = $_.Exception.Message }
Check 'cannot find the app -> clear advice' ($msg -like '*Open it from the Start menu*') 'True'
function Start-DockerDesktopApp { $true }
$msg = ''; try { Confirm-DockerRunning -JustInstalled $true } catch { $msg = $_.Exception.Message }
Check 'times out -> mentions agreement, restart and sign-out' (($msg -like '*accept its agreement*') -and ($msg -like '*restart*') -and ($msg -like '*sign out*')) 'True'
$msg = ''; try { Confirm-DockerRunning -JustInstalled $false } catch { $msg = $_.Exception.Message }
Check 'not just installed -> no restart advice' ($msg -like '*restart the computer*') 'False'

Write-Host '--- -SkipDocker (testing only): Docker is not installed and cannot run'
function Test-IsWindowsHost { $true }
function Resolve-ProjectFolder { param($Source) 'C:\eleVADR' }
function Get-NodeStatus { [pscustomobject]@{ Version = [version]'22.23.5'; Ok = $true; TooNew = $false } }
function Confirm-DockerRunning { param($JustInstalled) $script:calls.Add("docker-check:$JustInstalled") }
function Remove-StaleSecrets { param($Project) $script:calls.Add('stale-secrets') }
function Invoke-Bat { param($Project, $Name) $script:calls.Add("bat:$Name"); return 0 }
function Wait-Port { param($Port, $TimeoutSeconds) $true }
function Update-SessionPath { }
function Confirm-Step { param($Title, $Details) $script:calls.Add("prompt:$Title") }
function Confirm-DockerLicense { $script:calls.Add('license') }
$NoStart = [System.Management.Automation.SwitchParameter]$false
$SkipDocker = [System.Management.Automation.SwitchParameter]$true
function Get-DockerStatus { [pscustomobject]@{ Installed = $false; Running = $false } }
$script:pythonInstalled = $false
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $script:pythonInstalled } }
function Invoke-ElevatedInstall { param($Components) $script:calls.Add('elevate:' + ($Components -join '+')); $script:pythonInstalled = $true }
$script:calls.Clear(); $r = RunMain
Check 'completes'                         $r 'OK'
Check 'installs what is missing but not Docker' (($script:calls | Where-Object { $_ -like 'elevate:*' }) -join '') 'elevate:python'
Check 'never checks or starts Docker'     (($script:calls -join ' ') -match 'docker-check|Make sure Docker') 'False'
Check 'stops before first-run, which needs Docker' (($script:calls -join ' ') -match 'bat:') 'False'
function Get-PythonStatus { [pscustomobject]@{ Version = [version]'3.12.10'; Ok = $true } }
$script:calls.Clear(); $r = RunMain
Check 'with nothing else missing: completes, installs nothing' ((($script:calls -join ' ') -match 'elevate') -or ($r -ne 'OK')) 'False'
Check '...and asks no Docker licence question' (($script:calls -join ' ') -match 'license') 'False'
$SkipDocker = [System.Management.Automation.SwitchParameter]$false
function Get-DockerStatus { [pscustomobject]@{ Installed = $true; Running = $true } }
$script:calls.Clear(); $r = RunMain
Check 'without the switch Docker is checked again' (($script:calls -join ' ') -match 'docker-check') 'True'

Write-Host ''
Write-Host "RESULT: $pass passed, $fail failed"
exit ($(if ($fail -eq 0) { 0 } else { 1 }))
