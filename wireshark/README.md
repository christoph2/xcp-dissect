# XCP Wireshark Lua Dissector

Lua dissector for the ASAM MC-1 XCP (Universal Measurement and Calibration
Protocol). Decodes XCP frames in both **XCP on CAN / CAN FD** and
**XCP on Ethernet/UDP** captures.

## Installation

1. Locate Wireshark's **Personal Lua Plugins** directory:

   | OS | Path |
   |---|---|
   | Linux / macOS | `~/.config/wireshark/plugins/` |
   | Windows | `%APPDATA%\Wireshark\plugins\` |

2. Copy `xcp.lua` into that directory.

3. Restart Wireshark, or reload Lua plugins via  
   **Analyze → Reload Lua Plugins** (`Ctrl+Shift+L`).

## Configuration

Open **Edit → Preferences → Protocols → XCP** to configure:

| Preference | Default | Description |
|---|---|---|
| Master CAN-ID | `0x7E0` | CAN-ID of the XCP master (tool side) |
| Slave CAN-ID  | `0x7E1` | CAN-ID of the XCP slave (ECU) |
| UDP port      | `5555` | XCP on Ethernet UDP port |
| TCP port      | `5555` | XCP on Ethernet TCP port |
| XCP/ETH transport header | enabled | Strip the 4-byte `LEN+CTR` header |

For **extended CAN IDs** (29-bit), enter the full numeric value
(e.g. `0x18DAF100`).

## Transport layer support

### XCP on CAN

The dissector registers as a **heuristic dissector** for CAN/CAN FD frames.
It uses the configured Master/Slave CAN-IDs to determine frame direction
(CMD vs. RESPONSE).

To decode CAN captures, open a `.pcap` or `.pcapng` file containing CAN
frames (e.g. captured with `candump -l` and converted with `log2pcap`, or
captured directly by Wireshark with a SocketCAN interface).

### XCP on Ethernet/UDP

Automatically applied to UDP/TCP port **5555**. For non-standard ports,
right-click a packet → **Decode As → XCP**, or change the port preference.

The dissector optionally strips the 4-byte XCP/ETH transport header
(`LEN[2] + CTR[2]`) before dissecting the XCP payload.

## Supported XCP services

All mandatory services and most optional services from
**ASAM XCP Part 2 — Base Protocol**:

| Category | Services |
|---|---|
| Standard | CONNECT, DISCONNECT, GET_STATUS, SYNCH, GET_COMM_MODE_INFO |
| Calibration | GET_ID, SET_MTA, UPLOAD, SHORT_UPLOAD, DOWNLOAD, SHORT_DOWNLOAD, MODIFY_BITS |
| Page switching | SET_CAL_PAGE, GET_CAL_PAGE, GET/SET_SEGMENT_MODE, COPY_CAL_PAGE |
| DAQ | CLEAR_DAQ_LIST, SET_DAQ_PTR, WRITE_DAQ, SET/GET_DAQ_LIST_MODE, START_STOP_*, GET_DAQ_* |
| Programming | PROGRAM_START, PROGRAM_CLEAR, PROGRAM, PROGRAM_RESET, GET_PGM_PROCESSOR_INFO, GET_SECTOR_INFO |
| Responses | Positive Response (OK), Error (with error code), Event, Service Request, DTO |
| Transport Layer | GET_SLAVE_ID (CAN/ETH), GET_DAQ_ID, SET_DAQ_ID (CAN), GET_SLAVE_ID_EXTENDED, SET_SLAVE_IP_ADDRESS (ETH) |

## Request/Response Correlation

The dissector tracks the last CMD opcode per conversation so that positive
responses can be decoded with full context (e.g. a `0xFF` response to
`CONNECT` is decoded with all CONNECT response fields, whereas a `0xFF`
response to `BUILD_CHECKSUM` shows the checksum method and value).
