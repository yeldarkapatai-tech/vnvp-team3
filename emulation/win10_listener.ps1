# Slammer-Lab-UDP1434 -- safe emulation listener + fileless memory marker
# Run as Administrator, on Win10 (192.168.56.106). VNVP CYB3003-ENG-2, Team 3.
# Safe emulation only: no exploit code, no real worm payload (requirements section 8).

# 1) Open the port on the host-only interface only
New-NetFirewallRule -DisplayName "Slammer-Lab-UDP1434" -Direction Inbound -Protocol UDP -LocalPort 1434 -Action Allow -ErrorAction SilentlyContinue

# 2) Fileless marker: a benign string resident only in THIS process's memory.
#    Stand-in for Slammer's own in-memory, no-disk-footprint behaviour.
$signature = "SlammerFilelessMarker_GetTickCount_sendto_1434"
Write-Host "[*] Signature loaded in memory (for the YARA memory-dump test): $signature"

# 3) Benign stand-in for the SQL Server Resolution Service: reads one packet, reports it
$udp = New-Object System.Net.Sockets.UdpClient(1434)
Write-Host "[*] Listening on UDP/1434 ..."
$ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
$bytes = $udp.Receive([ref]$ep)
Write-Host "[+] Received $($bytes.Length) bytes from $($ep.Address):$($ep.Port)"
$udp.Close()

# 4) Keep the process alive so you can take a memory dump of THIS powershell.exe
#    Task Manager -> Details tab -> find this PID -> right click -> "Create dump file"
#    Do this BEFORE pressing Enter below.
Write-Host ""
Write-Host "[*] Process ID of this PowerShell session: $PID"
Write-Host "[*] Keep this window open. Take the memory dump now (Task Manager -> Details -> PID $PID -> Create dump file)."
Write-Host "[*] Press Enter here only AFTER you have the .dmp file."
Read-Host | Out-Null

# 5) Clean-up
Remove-NetFirewallRule -DisplayName "Slammer-Lab-UDP1434" -ErrorAction SilentlyContinue
Write-Host "[*] Firewall rule removed. Revert the VM to the clean-baseline snapshot before the next run."
