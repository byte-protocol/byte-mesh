# Real test of «Whole device over BYTE» on Windows, elevated part (one UAC): see realtest_windows.py and docs/WHOLE-DEVICE.md.
#   powershell -ExecutionPolicy Bypass -File realtest_windows.ps1 -Work <dir> -Bin <dir with tun2proxy-bin.exe + wintun.dll> -User <DOMAIN\user> -Python <python.exe>
# 1. sets up the helper (install_windows.ps1), 2. pktmon records the physical adapters (96 bytes per packet),
# 3. runs the two rounds (python realtest_windows.py run), 4. stops pktmon, writes pcapng, 5. helper --cleanup as a last
# safety net (undoes anything left over), 6. RESULT line in <Work>\elevated.log.
param([Parameter(Mandatory = $true)][string]$Work, [Parameter(Mandatory = $true)][string]$Bin,
      [Parameter(Mandatory = $true)][string]$User, [Parameter(Mandatory = $true)][string]$Python)
$log = Join-Path $Work "elevated.log"
function Say($t) { Add-Content -Path $log -Value ((Get-Date -Format "HH:mm:ss ") + $t) -Encoding UTF8 }
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
try {
    Say "start"
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src "install_windows.ps1") -User $User -Bin $Bin *>> $log
    if ($LASTEXITCODE -ne 0) { throw "install failed" }
    pktmon stop 2>$null | Out-Null
    pktmon filter remove | Out-Null
    $etl = Join-Path $Work "capture.etl"
    pktmon start --capture --comp nics --pkt-size 96 -f $etl -s 400 *>> $log
    Say "pktmon started"
    & $Python -u (Join-Path $src "realtest_windows.py") run --work $Work *>> $log
    Say "run exit $LASTEXITCODE"
} catch {
    Say ("ERROR " + $_.Exception.Message)
} finally {
    pktmon stop *>> $log
    pktmon etl2pcap (Join-Path $Work "capture.etl") --out (Join-Path $Work "capture.pcapng") *>> $log
    & "C:\Program Files\BYTE VPN Helper\python.exe" -I -S "C:\Program Files\BYTE VPN Helper\byte_vpn_helper.py" --cleanup *>> $log
    Say ("helper after cleanup: " + (Get-Content "$env:ProgramData\BYTE-VPN\state.json" -Raw -ErrorAction SilentlyContinue))
    Say "RESULT DONE"
}
