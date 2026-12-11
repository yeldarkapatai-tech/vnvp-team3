# VNVP Team 3 — SQL Slammer / Sapphire (2003)
## Stage 2 — Detection Rules v1

**Team:** Kenes Ansar (Detection engineer), Kapatai Yeldar (Malware analyst & Defense lead)
**Course:** CYB3003-ENG-2 · VNVP Course Project
**Repository:** https://github.com/yeldarkapatai-tech/vnvp-team3

## Specimen

SQL Slammer / Sapphire — fileless UDP worm (2003), exploits a buffer overflow in the
SQL Server Resolution Service (UDP/1434), MS02-039 / CVE-2002-0649.

Techniques analysed in this stage (per the Team 3 variant brief):
- **In-memory / fileless execution** (ATT&CK T1620)
- **Network-level indicators / single-packet UDP propagation** (ATT&CK T1498, T1498.001)

Defensive study only. No live malware, no exploit code. All scripts in `emulation/`
reproduce only benign traces (a listening socket, a fixed-size packet, a marker
string in memory) — never the real overflow or shellcode. See `VNVP_Team3_Stage1.pdf`,
section 8, for the full safety rules this project follows.

## Lab topology

- **Kali Linux** — `192.168.56.102` — sends the safe-emulation packet, runs YARA
- **Windows 10** — `192.168.56.106` — runs the benign listener + Sysmon
- Both VMs on a VirtualBox **host-only** network (`192.168.56.0/24`) — no bridged
  adapter, no NAT, no Internet route
- Sysmon config: `lab/sysmonconfig-export.xml` (SwiftOnSecurity baseline)
- Snapshot discipline: the Win10 VM is reverted to the `clean-baseline` snapshot
  before every run

## Repository structure

```
rules/
  yara/
    fileless_rule.yar            -- T1620, memory-dump marker
    yara_packet_pattern.yar      -- T1498.001, pcap byte pattern
    yara_log_artifact.yar        -- T1498, exported Sysmon log
  sigma/
    sigma_udp1434_generic.yml    -- T1498, any UDP/1434 connection
    sigma_udp1434_subnet.yml     -- T1498, scoped to 192.168.56.0/24
    sigma_udp1434_sourcehost.yml -- T1498.001, exact Kali<->Win10 pairing
emulation/
  win10_listener.ps1             -- Win10: benign UDP/1434 listener + memory marker
  slammer_emulate.py             -- Kali: sends the 376-byte benign packet
lab/
  sysmonconfig-export.xml        -- Sysmon configuration used on the Win10 VM
```

## How to repeat the tests

### 1. Network-level indicators

1. Revert Win10 to the `clean-baseline` snapshot.
2. On Win10 (PowerShell, as Administrator):
   ```
   powershell -ExecutionPolicy Bypass -File emulation\win10_listener.ps1
   ```
3. On Kali:
   ```
   python3 emulation/slammer_emulate.py
   ```
4. On Win10, open Event Viewer → Applications and Services Logs → Microsoft →
   Windows → Sysmon → Operational: an Event ID 3 record appears with
   `Protocol udp` and port `1434` on one side of the `192.168.56.102` /
   `192.168.56.106` exchange. This is the evidence for all three
   `rules/sigma/sigma_udp1434_*.yml` rules.
5. "Quiet on a clean VM": check the same log **before** step 2/3 — no Event ID 3
   record on port 1434 exists yet.

### 2. In-memory / fileless execution

1. Repeat steps 1–3 above (fresh `clean-baseline` run).
2. While `win10_listener.ps1` is still running (before pressing Enter), open
   **Task Manager → Details**, find the listening `powershell.exe` PID printed
   by the script, right-click it → **Create dump file**.
3. Copy the resulting `.dmp` to Kali.
4. On Kali:
   ```
   yara rules/yara/fileless_rule.yar powershell.DMP
   ```
   Expected: `Slammer_Fileless_Marker powershell.DMP` (fires).
5. Quiet case: dump an unrelated clean process (e.g. `cmd.exe`) the same way and
   run the same command — no output (no match).

### 3. Packet-capture and log-artefact rules (supporting evidence)

- `rules/yara/yara_packet_pattern.yar` — run against a `.pcap` captured with
  ```
  sudo tcpdump -i <iface> -w capture.pcap udp port 1434
  ```
  while step 1.3 runs. Fires on a capture containing the packet, quiet on a
  capture with no such traffic.
- `rules/yara/yara_log_artifact.yar` — run against a Sysmon log exported via
  Event Viewer → **Save All Events As...** (`.xml`). Fires on a log exported
  after a run, quiet on one exported before any run.

## Detection rules summary

| Rule | Type | ATT&CK ID | Checks |
|---|---|---|---|
| `fileless_rule.yar` | YARA, memory dump | T1620 | Marker string resident in process memory |
| `yara_packet_pattern.yar` | YARA, pcap | T1498.001 | 376-byte emulation payload pattern |
| `yara_log_artifact.yar` | YARA, log text | T1498 | Lab IP pair + port 1434 + udp in exported log |
| `sigma_udp1434_generic.yml` | Sigma, Sysmon Event ID 3 | T1498 | Any UDP/1434 connection |
| `sigma_udp1434_subnet.yml` | Sigma, Sysmon Event ID 3 | T1498 | UDP/1434 inside 192.168.56.0/24 |
| `sigma_udp1434_sourcehost.yml` | Sigma, Sysmon Event ID 3 | T1498.001 | Exact Kali <-> Win10 host pairing |

Full technique analysis, annotated source fragments and test-evidence screenshots
are in `VNVP_Team3_Stage2.pdf` (submitted separately on the course page).

## Safety

No live malware is used anywhere in this repository. Every script under
`emulation/` performs only benign actions (opening a socket, sending a fixed
benign payload, holding a marker string in memory) and is tested only inside
the team's own isolated, host-only lab VMs, per requirements section 8.
