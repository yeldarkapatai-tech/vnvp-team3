/*
 * yara_log_artifact.yar
 * Team 3 - VNVP CYB3003-ENG-2
 *
 * Detects the lab's specific source-IP / destination-port pairing inside
 * an exported Sysmon log (e.g. Event Viewer "Save All Events As..." -> XML,
 * or a CSV export). This is a log-text IOC, complementary to the memory-
 * based and packet-based rules: it lets the same evidence be re-checked
 * without re-opening Event Viewer.
 */
rule Slammer_Lab_Log_Artifact
{
    meta:
        description = "Matches the lab's Kali source IP together with UDP/1434 inside an exported Sysmon log file"
        attack_id = "T1498"
        author = "Team 3 - VNVP CYB3003-ENG-2"
        reference = "Team 3 lab plan, VNVP_Team3_Stage1.pdf"

    strings:
        $src_ip   = "192.168.56.102"
        $dst_ip   = "192.168.56.106"
        $port_tag = "1434"
        $proto    = "udp" nocase

    condition:
        all of them
}
