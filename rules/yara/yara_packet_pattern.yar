/*
 * yara_packet_pattern.yar
 * Team 3 - VNVP CYB3003-ENG-2
 *
 * Detects the safe-emulation packet's byte pattern (single 0x04 byte
 * followed by 375 bytes of 0x41 "A") inside a saved packet capture
 * (.pcap / .pcapng) file. This models a file-level artefact of the
 * "single-packet UDP propagation" technique: the capture file left
 * behind by tcpdump/Wireshark during the demo, independent of Sysmon.
 */
rule Slammer_Emulation_Packet_Pattern
{
    meta:
        description = "Matches the benign 376-byte emulation payload (0x04 + 375x 0x41) used to reproduce the Slammer single-packet signature"
        attack_id = "T1498.001"
        author = "Team 3 - VNVP CYB3003-ENG-2"
        reference = "slammer_emulate.py, Team 3 lab plan"

    strings:
        $payload = { 04 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 }

    condition:
        $payload
}
