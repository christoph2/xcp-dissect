#!/usr/bin/env python3
"""
xcp_dissect usage example.

Demonstrates dissecting raw XCP frame payloads (transport headers stripped).
The Dissector is stateful: use one instance per XCP session so that
request/response correlation works correctly.
"""

from xcp_dissect import Direction, Dissector

d = Dissector()

# ── Typical CONNECT sequence ──────────────────────────────────────────────────

# Master sends CONNECT (normal mode)
frame_cmd = bytes([0xFF, 0x00])
print(d.dissect(frame_cmd, Direction.COMMAND))
# -> CONNECT(mode = NORMAL)

# Slave replies with positive response
# resources=0x05 (CAL_PAG+DAQ), commModeBasic=0x00 (INTEL,BYTE),
# maxCto=8, maxDto=8, version=1.0
frame_resp = bytes([0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00])
print(d.dissect(frame_resp, Direction.RESPONSE))
# <- OK(resources = { CAL_PAG DAQ }, commModeBasic = {...}, maxCto=8, ...)

# ── GET_STATUS ────────────────────────────────────────────────────────────────
d2 = Dissector()

print(d2.dissect(bytes([0xFD]), Direction.COMMAND))
# -> GET_STATUS(

print(d2.dissect(bytes([0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]), Direction.RESPONSE))
# <- OK(sessionStatus = {...}, protected = { }, sessionConfigurationId = 0)

# ── Error response ────────────────────────────────────────────────────────────
d3 = Dissector()

print(d3.dissect(bytes([0xFF]), Direction.COMMAND))   # CONNECT
print(d3.dissect(bytes([0xFE, 0x20]), Direction.RESPONSE))
# <- ERROR(CMD_UNKNOWN)

# ── Iterate over a list of frames ─────────────────────────────────────────────
frames = [
    (bytes([0xF6, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x20]), Direction.COMMAND),   # SET_MTA
    (bytes([0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), Direction.RESPONSE),  # OK
    (bytes([0xF5, 0x04]),                                      Direction.COMMAND),   # UPLOAD 4 bytes
    (bytes([0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]),             Direction.RESPONSE),  # data
]

d4 = Dissector()
for payload, direction in frames:
    result = d4.dissect(payload, direction)
    if result:
        print(result)
