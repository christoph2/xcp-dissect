# xcp-dissect

Python bindings for **libxcpdissect** — a transport-layer-agnostic XCP
(ASAM MC-1) protocol frame dissector.

## Installation

```bash
pip install .
```

Requirements: Python ≥ 3.8, a C++17 compiler, CMake ≥ 3.16, pybind11.

## Quick start

```python
from xcp_dissect import Dissector, Direction

d = Dissector()

# Master sends CONNECT (normal mode)
print(d.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
# -> CONNECT(mode = NORMAL)

# Slave replies
print(d.dissect(bytes([0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00]),
                Direction.RESPONSE))
# <- OK(resources = { CAL_PAG DAQ }, ...)
```

## API

### `Direction`

| Value | Meaning |
|---|---|
| `Direction.COMMAND`  | Master → Slave (CMD / STIM) |
| `Direction.RESPONSE` | Slave → Master (RES / ERR / EV / SERV / DTO) |

### `TransportLayer`

| Value | Meaning |
|---|---|
| `TransportLayer.CAN` | XCP on CAN / CAN FD |
| `TransportLayer.USB` | XCP on USB |
| `TransportLayer.ETH` | XCP on Ethernet/UDP |

### `Dissector`

```python
class Dissector:
    def dissect(
        self,
        data: bytes | bytearray,
        direction: Direction,
        include_dtos: bool = False,
    ) -> str: ...
```

- `data` — raw XCP payload bytes (transport headers stripped).
- `direction` — frame direction.
- `include_dtos` — include DTO frames in output (default `False`).
- Returns a human-readable dissection string, or `""` for suppressed DTOs.

One `Dissector` instance per XCP session for correct CMD/RES correlation.

## Supported XCP services

All mandatory and most optional services from ASAM XCP Part 2 (Base Protocol):
CONNECT, DISCONNECT, GET_STATUS, SYNCH, GET_COMM_MODE_INFO, GET_ID,
SET_REQUEST, GET_SEED, UNLOCK, SET_MTA, UPLOAD, SHORT_UPLOAD,
BUILD_CHECKSUM, TRANSPORT_LAYER_CMD, USER_CMD, DOWNLOAD, DOWNLOAD_NEXT,
DOWNLOAD_MAX, SHORT_DOWNLOAD, MODIFY_BITS, and all CAL/PAG, DAQ, and
PGM commands.
Transport-layer sub-commands: GET_SLAVE_ID (CAN/ETH), GET_DAQ_ID,
SET_DAQ_ID, GET_SLAVE_ID_EXTENDED, SET_SLAVE_IP_ADDRESS.
