#!/usr/bin/env python3
"""
scapy_example.py — Craft, inspect and capture XCP/ETH packets with Scapy.

Prerequisites:
    pip install scapy
    pip install xcp-dissect   # or run from the project root after building

Usage:
    python scapy_example.py
"""

from scapy.all import IP, UDP, rdpcap
from xcp_dissect.scapy_xcp import (
    XCPTransport,
    XCPConnect, XCPDisconnect, XCPGetStatus,
    XCPSetMTA, XCPUpload, XCPShortUpload,
    XCPDownload, XCPShortDownload,
    XCPSetDaqPtr, XCPWriteDaq, XCPSetDaqListMode,
    XCPStartStopDaqList, XCPStartStopSynch,
    XCPAllocDaq, XCPAllocOdt, XCPAllocOdtEntry, XCPFreeDaq,
    XCPPositiveResponse, XCPNegativeResponse,
)
from xcp_dissect import Dissector, Direction


def section(title):
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print('=' * 60)


# ---------------------------------------------------------------------------
# 1. Crafting command packets
# ---------------------------------------------------------------------------
section("Crafting XCP command packets")

# CONNECT — normal mode
connect_pkt = XCPTransport() / XCPConnect(mode=0)
print("\n-- XCPTransport / XCPConnect --")
connect_pkt.show()

# SET_MTA then UPLOAD
set_mta = XCPTransport(ctr=1) / XCPSetMTA(address=0x0800_0000, address_extension=0)
upload  = XCPTransport(ctr=2) / XCPUpload(num_elements=8)
print("\n-- SET_MTA --")
set_mta.show()
print("\n-- UPLOAD --")
upload.show()

# SHORT_DOWNLOAD
short_dl = XCPTransport(ctr=3) / XCPShortDownload(
    num_elements=4,
    address_extension=0,
    address=0xDEAD_0000,
    data=b"\x01\x02\x03\x04",
)
print("\n-- SHORT_DOWNLOAD --")
short_dl.show()

# ---------------------------------------------------------------------------
# 2. Building a complete IP/UDP stack
# ---------------------------------------------------------------------------
section("Full IP/UDP/XCP stack")

full_pkt = (
    IP(dst="192.168.1.10")
    / UDP(sport=12345, dport=5555)
    / XCPTransport(ctr=42)
    / XCPConnect(mode=0)
)
print()
full_pkt.show2()

# ---------------------------------------------------------------------------
# 3. Serialise and re-parse raw bytes
# ---------------------------------------------------------------------------
section("Serialise → parse round-trip")

raw = bytes(connect_pkt)
print(f"\nRaw bytes: {raw.hex()}")
parsed = XCPTransport(raw)
print("\nParsed packet:")
parsed.show()

# Verify the len field was auto-filled
assert parsed.len == 2, f"Expected len=2, got {parsed.len}"
print(f"✓ XCPTransport.len auto-filled correctly: {parsed.len}")

# ---------------------------------------------------------------------------
# 4. Parse a raw XCP/ETH frame (transport header + CONNECT command)
# ---------------------------------------------------------------------------
section("Parsing raw XCP/ETH bytes")

raw_frame = bytes([
    0x02, 0x00,       # len = 2  (little-endian)
    0x00, 0x00,       # ctr = 0
    0xFF, 0x00,       # CONNECT, mode = NORMAL
])
frame = XCPTransport(raw_frame)
frame.show()

# Access payload fields
xcp_payload = bytes(frame.payload)
print(f"\nXCP payload bytes: {xcp_payload.hex()}")

# ---------------------------------------------------------------------------
# 5. Using the C++ Dissector alongside Scapy layers
# ---------------------------------------------------------------------------
section("C++ Dissector + Scapy")

d = Dissector()

commands = [
    ("CONNECT",       bytes([0xFF, 0x00])),
    ("GET_STATUS",    bytes([0xFD])),
    ("SET_MTA",       bytes([0xF6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x08])),
    ("UPLOAD(4)",     bytes([0xF5, 0x04])),
    ("FREE_DAQ",      bytes([0xD6])),
    ("ALLOC_DAQ(3)",  bytes([0xD5, 0x00, 0x03, 0x00])),
]

for name, payload in commands:
    result = d.dissect(payload, Direction.COMMAND)
    print(f"  {name:20s}  →  {result}")

# ---------------------------------------------------------------------------
# 6. DAQ configuration sequence
# ---------------------------------------------------------------------------
section("DAQ configuration sequence")

daq_packets = [
    XCPTransport(ctr=10) / XCPFreeDaq(),
    XCPTransport(ctr=11) / XCPAllocDaq(daq_count=2),
    XCPTransport(ctr=12) / XCPAllocOdt(daq_list_number=0, odt_count=1),
    XCPTransport(ctr=13) / XCPAllocOdtEntry(daq_list_number=0, odt_number=0, odt_entries_count=3),
    XCPTransport(ctr=14) / XCPSetDaqPtr(daq_list_number=0, odt_number=0, odt_entry_number=0),
    XCPTransport(ctr=15) / XCPWriteDaq(bit_offset=0xFF, size_of_element=4, address=0x2000_1000),
    XCPTransport(ctr=16) / XCPSetDaqListMode(
        mode=0x10,             # TIMESTAMP bit
        daq_list_number=0,
        event_channel_number=1,
        transmission_rate_prescaler=1,
        daq_list_priority=0,
    ),
    XCPTransport(ctr=17) / XCPStartStopDaqList(mode="SELECT", daq_list_number=0),
    XCPTransport(ctr=18) / XCPStartStopSynch(mode="START_SELECTED"),
]

for pkt in daq_packets:
    layer = pkt.payload
    cmd_bytes = bytes(layer)
    dissected = d.dissect(cmd_bytes, Direction.COMMAND)
    print(f"  ctr={pkt.ctr:3d}  len={pkt.len}  {dissected}")

# ---------------------------------------------------------------------------
# 7. Reading a pcap file (commented out — provide your own capture file)
# ---------------------------------------------------------------------------
section("Reading a pcap file (example — disabled)")

# Uncomment and supply a pcap path to use:
#
# pkts = rdpcap("xcp_capture.pcap")
# xcp_pkts = [p for p in pkts if XCPTransport in p]
# print(f"Found {len(xcp_pkts)} XCP packets")
# for p in xcp_pkts[:5]:
#     p[XCPTransport].show()
#     xcp_payload = bytes(p[XCPTransport].payload)
#     # Heuristic: dport 5555 → command direction, sport 5555 → response
#     direction = Direction.COMMAND if p[UDP].dport == 5555 else Direction.RESPONSE
#     print(d.dissect(xcp_payload, direction))

print("\n  (Disabled — set pcap path above to enable)")

print("\n✓ All examples completed successfully.")
