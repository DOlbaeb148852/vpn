#!/usr/bin/env python3
"""Расчёт накладных расходов туннеля при внешнем MTU 1500."""
MTU = 1500
IP = {"IPv4": 20, "IPv6": 40}
UDP = 8
PROTOCOLS = {
    # type 1 + reserved 3 + receiver 4 + counter 8, затем тег 16
    "WireGuard": 16 + 16,
    # DATA_V2: opcode и peer-id 4, packet-id 4, тег GCM 16
    "OpenVPN (UDP, AES-256-GCM, tun)": 4 + 4 + 16,
}

print("| Протокол | Внешний IP | Накладные, байт | Макс. внутренний пакет | Макс. ping -s | Доля при 1500 |")
print("|---|---|---|---|---|---|")
for name, own in PROTOCOLS.items():
    for version, size in IP.items():
        total = size + UDP + own
        inner = MTU - total
        print(f"| {name} | {version} | {total} | {inner} | {inner - 28} | {total / MTU:.1%} |")
