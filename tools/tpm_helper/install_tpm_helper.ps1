# BYTE TPM helper: one-time setup, run elevated (one UAC). See docs/TPM-PURSE.md.
#
#   powershell -ExecutionPolicy Bypass -File install_tpm_helper.ps1 -User <DOMAIN\user> [-Python <dir>] [-Log <file>]
#
# 1. Copies the helper and its own Python runtime (standard library only) to C:\Program Files\BYTE TPM Helper:
#    only administrators can change what runs elevated (a script in a user folder would hand admin rights to any
#    program of the user).
# 2. C:\ProgramData\BYTE-TPM\req (the user may create request files) and \resp (only administrators write, the user reads).
# 3. Scheduled task \BYTE\TPM-Helper: no trigger (runs only when the app starts it for a payment), highest rights,
#    interactive token of the user (no password stored), the user may start it (task security descriptor), ends itself.
param(
    [Parameter(Mandatory = $true)][string]$User,
    [string]$Python = "$env:LOCALAPPDATA\Programs\Python\Python310",
    [string]$Log = "$env:ProgramData\BYTE-TPM\install.log"
)
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = Join-Path $env:ProgramFiles "BYTE TPM Helper"
$spool = Join-Path $env:ProgramData "BYTE-TPM"
New-Item -ItemType Directory -Force $spool | Out-Null
function Say($t) { $l = (Get-Date -Format "yyyy-MM-dd HH:mm:ss ") + $t; Write-Output $l; Add-Content -Path $Log -Value $l -Encoding UTF8 }

try {
    $sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    Say "start, user $User ($sid), python $Python"

    # 1. helper + runtime
    New-Item -ItemType Directory -Force $dst | Out-Null
    foreach ($f in Get-ChildItem $Python -File | Where-Object { $_.Name -match '^(python\.exe|pythonw\.exe|python3\d*\.dll|vcruntime.*\.dll)$' }) {
        Copy-Item $f.FullName $dst -Force
    }
    robocopy (Join-Path $Python "DLLs") (Join-Path $dst "DLLs") /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    robocopy (Join-Path $Python "Lib") (Join-Path $dst "Lib") /MIR /NFL /NDL /NJH /NJS /NP /XD site-packages test tests idlelib tkinter turtledemo ensurepip lib2to3 __pycache__ | Out-Null
    Copy-Item (Join-Path $src "tpm_helper.py") $dst -Force
    # Program Files ACL is inherited (users read/execute only); make sure no extra write right sneaked in
    icacls $dst /reset /T /Q | Out-Null
    Say "copied to $dst"
    $ErrorActionPreference = "Continue"    # a native program writing to stderr must not abort the setup
    $out = & (Join-Path $dst "python.exe") -I -S (Join-Path $dst "tpm_helper.py") --define 2>&1
    $ErrorActionPreference = "Stop"
    Say ("counters (exit $LASTEXITCODE): " + (($out | ForEach-Object { "$_" }) -join "; "))

    # 2. spool with tight rights
    foreach ($d in @("req", "resp")) { New-Item -ItemType Directory -Force (Join-Path $spool $d) | Out-Null }
    icacls $spool /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${sid}:(OI)(CI)RX" /Q | Out-Null
    icacls (Join-Path $spool "req") /grant "*${sid}:(OI)(CI)M" /Q | Out-Null
    Say "spool $spool (req: user modify, resp: user read)"

    # 3. scheduled task through the COM interface (security descriptor: the user may read and run it)
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $root = $svc.GetFolder("\")
    try { $folder = $svc.GetFolder("\BYTE") } catch { $folder = $root.CreateFolder("BYTE") }
    $def = $svc.NewTask(0)
    $def.RegistrationInfo.Description = "BYTE purse: TPM spend proof for one payment (Hash, NV_Read, NV_Increment, signed audit digest). Started by the BYTE app, ends by itself."
    $def.Principal.UserId = $sid
    $def.Principal.LogonType = 3            # TASK_LOGON_INTERACTIVE_TOKEN: no stored password
    $def.Principal.RunLevel = 1             # TASK_RUNLEVEL_HIGHEST
    $def.Settings.MultipleInstances = 1     # TASK_INSTANCES_QUEUE
    $def.Settings.ExecutionTimeLimit = "PT2M"
    $def.Settings.DisallowStartIfOnBatteries = $false
    $def.Settings.StopIfGoingOnBatteries = $false
    $def.Settings.AllowDemandStart = $true
    $def.Settings.Hidden = $true
    $act = $def.Actions.Create(0)
    $act.Path = Join-Path $dst "pythonw.exe"
    $act.Arguments = "-I -S `"$(Join-Path $dst 'tpm_helper.py')`""
    $act.WorkingDirectory = $dst
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;$sid)"
    try {
        $folder.RegisterTaskDefinition("TPM-Helper", $def, 6, $sid, $null, 3, $sddl) | Out-Null
    } catch {
        Say ("register with security descriptor failed (" + $_.Exception.Message + "), registering first, then setting it")
        $folder.RegisterTaskDefinition("TPM-Helper", $def, 6, $sid, $null, 3) | Out-Null
        $folder.GetTask("TPM-Helper").SetSecurityDescriptor($sddl, 0)
    }
    Say ("task \BYTE\TPM-Helper registered (highest, interactive token), security: " + $folder.GetTask("TPM-Helper").GetSecurityDescriptor(4))

    # self-test: one info request through the task
    $rid = -join ((1..16) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
    Set-Content -Path (Join-Path $spool "req\$rid.json") -Value '{"op": "info"}' -Encoding ASCII
    $folder.GetTask("TPM-Helper").Run($null) | Out-Null
    $ans = Join-Path $spool "resp\$rid.json"
    for ($i = 0; $i -lt 100 -and -not (Test-Path $ans); $i++) { Start-Sleep -Milliseconds 200 }
    if (Test-Path $ans) { Say ("self-test info: " + (Get-Content $ans -Raw)); Remove-Item $ans } else { Say "self-test info: no answer within 20 s" }
    Say "RESULT OK"
} catch {
    Say ("RESULT FAIL " + $_.Exception.Message)
    exit 1
}
