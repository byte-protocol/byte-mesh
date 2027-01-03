# BYTE network adapter helper («Whole device over BYTE»): one-time setup, run elevated (one UAC). See docs/WHOLE-DEVICE.md.
#
#   powershell -ExecutionPolicy Bypass -File install_windows.ps1 -User <DOMAIN\user> -Bin <dir> [-Python <dir>] [-Log <file>]
#
# -Bin holds tun2proxy-bin.exe (tun2proxy 0.8.7, built from crates.io) and wintun.dll (wintun.net 0.14.1, signed by
# WireGuard LLC; the signature is checked here).
# 1. Copies the helper, tun2proxy, wintun.dll and its own Python runtime (standard library only) to
#    C:\Program Files\BYTE VPN Helper: only administrators can change what runs elevated.
# 2. C:\ProgramData\BYTE-VPN\req (the user may create request files), state.json/journal.json only administrators write.
# 3. Scheduled task \BYTE\VPN-Helper: no trigger (runs only while the switch is on), highest rights, interactive token
#    of the user (no password stored), the user may start it (task security descriptor), ends itself when off.
# 4. Self-test: the task runs once with --cleanup (undoes any leftover of an unfinished run, writes state.json).
param(
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$Bin,
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python310",
    [string]$Log = "$env:ProgramData\BYTE-VPN\install.log"
)
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $env:ProgramFiles "BYTE VPN Helper"
$spool = Join-Path $env:ProgramData "BYTE-VPN"
New-Item -ItemType Directory -Force $spool | Out-Null
function Say($t) { $l = (Get-Date -Format "yyyy-MM-dd HH:mm:ss ") + $t; Write-Output $l; Add-Content -Path $Log -Value $l -Encoding UTF8 }

try {
    $sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    Say "start, user $User ($sid), python $Python, bin $Bin"
    $sig = Get-AuthenticodeSignature (Join-Path $Bin "wintun.dll")
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "CN=WireGuard LLC") { throw "wintun.dll signature: $($sig.Status) $($sig.SignerCertificate.Subject)" }
    Say "wintun.dll signed by WireGuard LLC"

    # 1. helper + runtime + tunnel
    New-Item -ItemType Directory -Force $dst | Out-Null
    foreach ($f in Get-ChildItem $Python -File | Where-Object { $_.Name -match '^(python\.exe|pythonw\.exe|python3\d*\.dll|vcruntime.*\.dll)$' }) {
        Copy-Item $f.FullName $dst -Force
    }
    robocopy (Join-Path $Python "DLLs") (Join-Path $dst "DLLs") /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    robocopy (Join-Path $Python "Lib") (Join-Path $dst "Lib") /MIR /NFL /NDL /NJH /NJS /NP /XD site-packages test tests idlelib tkinter turtledemo ensurepip lib2to3 __pycache__ | Out-Null
    Copy-Item (Join-Path $src "byte_vpn_helper.py") $dst -Force
    Copy-Item (Join-Path $Bin "tun2proxy-bin.exe") $dst -Force
    Copy-Item (Join-Path $Bin "wintun.dll") $dst -Force
    icacls $dst /reset /T /Q | Out-Null
    Say "copied to $dst"

    # 2. spool with tight rights
    New-Item -ItemType Directory -Force (Join-Path $spool "req") | Out-Null
    icacls $spool /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${sid}:(OI)(CI)RX" /Q | Out-Null
    icacls (Join-Path $spool "req") /grant "*${sid}:(OI)(CI)M" /Q | Out-Null
    Say "spool $spool (req: user modify, rest: user read)"

    # 3. scheduled task through the COM interface (security descriptor: the user may read and run it)
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $root = $svc.GetFolder("\")
    try { $folder = $svc.GetFolder("\BYTE") } catch { $folder = $root.CreateFolder("BYTE") }
    $def = $svc.NewTask(0)
    $def.RegistrationInfo.Description = "BYTE: whole device over BYTE (network adapter, routes, DNS). Started by the BYTE app when its switch is turned on, switches back and ends by itself when off, not confirmed or the app is gone."
    $def.Principal.UserId = $sid
    $def.Principal.LogonType = 3            # TASK_LOGON_INTERACTIVE_TOKEN: no stored password
    $def.Principal.RunLevel = 1             # TASK_RUNLEVEL_HIGHEST
    $def.Settings.MultipleInstances = 2     # TASK_INSTANCES_IGNORE_NEW: the running helper serves new requests
    $def.Settings.ExecutionTimeLimit = "PT0S"
    $def.Settings.DisallowStartIfOnBatteries = $false
    $def.Settings.StopIfGoingOnBatteries = $false
    $def.Settings.AllowDemandStart = $true
    $def.Settings.Hidden = $true
    $act = $def.Actions.Create(0)
    $act.Path = Join-Path $dst "pythonw.exe"
    $act.Arguments = "-I -S `"$(Join-Path $dst 'byte_vpn_helper.py')`""
    $act.WorkingDirectory = $dst
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;$sid)"
    try {
        $folder.RegisterTaskDefinition("VPN-Helper", $def, 6, $sid, $null, 3, $sddl) | Out-Null
    } catch {
        Say ("register with security descriptor failed (" + $_.Exception.Message + "), registering first, then setting it")
        $folder.RegisterTaskDefinition("VPN-Helper", $def, 6, $sid, $null, 3) | Out-Null
        $folder.GetTask("VPN-Helper").SetSecurityDescriptor($sddl, 0)
    }
    Say ("task \BYTE\VPN-Helper registered (highest, interactive token), security: " + $folder.GetTask("VPN-Helper").GetSecurityDescriptor(4))

    # NRPT rule for every name («.»): the helper pins DNS to the adapter with it; check once that this Windows takes it
    try {
        Add-DnsClientNrptRule -Namespace "." -NameServers "10.0.0.1" -Comment "BYTE-whole-device-setup-test"
        Get-DnsClientNrptRule | Where-Object Comment -eq "BYTE-whole-device-setup-test" | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
        Say "NRPT rule «.» can be set and removed"
    } catch { Say ("NRPT test FAILED: " + $_.Exception.Message) }

    # 4. self-test: helper with --cleanup, directly (same files, elevated here)
    $ErrorActionPreference = "Continue"
    $out = & (Join-Path $dst "python.exe") -I -S (Join-Path $dst "byte_vpn_helper.py") --cleanup 2>&1
    $ErrorActionPreference = "Stop"
    Say ("self-test cleanup (exit $LASTEXITCODE): " + (Get-Content (Join-Path $spool "state.json") -Raw))
    Say "RESULT OK"
} catch {
    Say ("RESULT FAIL " + $_.Exception.Message)
    exit 1
}
