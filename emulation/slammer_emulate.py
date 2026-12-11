#!/usr/bin/env python3
# slammer_emulate.py -- SAFE EMULATION, no exploit code, VNVP CYB3003-ENG-2, Team 3
# Run on Kali (192.168.56.102). Sends one benign 376-byte UDP packet to the
# Win10 listener. Reproduces only the worm's network signature (port, size).

import socket

TARGET_IP = "192.168.56.106"
TARGET_PORT = 1434

payload = b"\x04" + b"A" * 375  # 376 bytes total, no shellcode

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(payload, (TARGET_IP, TARGET_PORT))
s.close()

print(f"[+] Sent {len(payload)}-byte benign packet to {TARGET_IP}:{TARGET_PORT}")
