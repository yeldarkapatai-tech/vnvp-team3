rule Slammer_Fileless_Marker
{
    meta:
        description = "Detects the in-memory marker used to safely emulate Slammer's fileless, no-disk-footprint behaviour. Benign emulation only, no real worm code."
        author = "Team 3 - VNVP CYB3003-ENG-2"
        attack_id = "T1620" // Reflective Code Loading (closest fit for fileless execution)
        reference = "eEye SQL Sapphire Worm Analysis; CAIDA, The Spread of the Sapphire/Slammer Worm"

    strings:
        $sig = "SlammerFilelessMarker_GetTickCount_sendto_1434" ascii wide

    condition:
        $sig
}
