# xcpdump / xcp-dissect

Tools for inspecting [ASAM MCD-1 XCP](https://www.asam.net/standards/detail/mcd-1-xcp/)
measurement and calibration traffic: a C++17 dissector, a Linux SocketCAN
sniffer, Python bindings with optional Scapy layers, and a Wireshark plugin.

![License: GPL-2.0-only OR BSD-3-Clause](https://img.shields.io/badge/license-GPL--2.0--only%20OR%20BSD--3--Clause-blue)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue)

![Wireshark showing decoded XCP traffic and protocol fields](docs/wireshark_screenshot.png)

## Components

| Component | Purpose | Platform / transport |
| --- | --- | --- |
| **libxcpdissect** | Turn XCP payloads into readable command and response descriptions. | C++17; transport-independent |
| **xcpdump** | Capture and annotate live CAN and CAN FD frames. | Linux / SocketCAN |
| **xcp-dissect** | Use the C++ dissector from Python via pybind11. | Python 3.8+ |
| **Scapy layer** | Construct and parse XCP packets and XCP/ETH headers. | Python / Scapy; UDP bindings |
| **Wireshark plugin** | Inspect XCP packets in Wireshark's packet list and protocol tree. | Lua; CAN/CAN FD, UDP and TCP |

The core processes **XCP payloads**, not transport frames. Callers must remove
transport headers and supply the direction. Its `Dissector` maintains
request/response state: use a separate instance for each session, feed packets
in order, and do not share an instance between threads without synchronization.
The Scapy and Wireshark dissectors implement their own packet parsing.

## Build from source

Requirements: CMake 3.16 or later and a C++17 compiler. The CLI additionally
requires Linux with SocketCAN.

```bash
git clone https://github.com/christoph2/xcp-dissect.git
cd xcp-dissect
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

The build produces static and shared `xcpdissect` libraries; on Linux it also
builds `xcpdump`. To install them, select an appropriate prefix:

```bash
cmake --install build --config Release --prefix /usr/local
```

Installing into a system directory may require elevated privileges. For CMake
consumers building from the source tree, link the `xcpdissect` target:

```cmake
add_subdirectory(path/to/xcp-dissect/lib xcpdissect)
target_link_libraries(my_target PRIVATE xcpdissect)
```

## Quick start

### C++: decode a command and response

```cpp
#include "xcpdissect.hpp"
#include <cstdint>
#include <iostream>

int main() {
    xcp::Dissector dissector;
    const uint8_t command[] = {0xFF, 0x00};
    const uint8_t response[] = {0xFF, 0x05, 0x00, 0x08,
                                0x08, 0x00, 0x01, 0x00};

    std::cout << dissector.dissect({command, sizeof(command)},
                                   xcp::Direction::COMMAND) << '\n';
    std::cout << dissector.dissect({response, sizeof(response)},
                                   xcp::Direction::RESPONSE) << '\n';
}
```

`COMMAND` means master-to-slave; `RESPONSE` means slave-to-master. Response
DTOs are suppressed by default; pass `true` as the third argument to include
them. The library uses little-endian accessors and expects sufficiently long
payloads for the command being decoded; validate untrusted or truncated frames
before passing them in.

### Linux: capture with xcpdump

```bash
xcpdump -c -t a -m 7E0 -s 7E1 can0
```

Both CAN IDs are required and are hexadecimal. `-m` and `-s` are described by
the program as the master and slave IDs; use eight hex digits for extended
IDs. `-c` enables colour, `-d` includes DTOs, and `-t` chooses absolute (`a`),
absolute with date (`A`), delta (`d`), or elapsed (`z`) timestamps.

> **Current limitation:** the implementation currently classifies frames
> matching `-s` as commands and frames matching `-m` as responses, opposite
> to the option descriptions. Account for this when interpreting output.

For a virtual interface, create and bring up `vcan0` before running the tool:

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
xcpdump -m 7E0 -s 7E1 vcan0
```

![xcpdump terminal output](docs/xcpdump_screenshot01.png)

### Python: decode payloads

From a source checkout, install the package in a virtual environment. The
build needs Python 3.8+, CMake and a C++17 compiler; the build backend installs
pybind11 as a build dependency.

```bash
python -m pip install ./python
# Optional Scapy integration:
python -m pip install "./python[scapy]"
```

```python
from xcp_dissect import Direction, Dissector

dissector = Dissector()
print(dissector.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
print(dissector.dissect(
    bytes([0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00]),
    Direction.RESPONSE,
))
```

`dissect` returns a string without a trailing newline; suppressed DTOs return
an empty string. Pass `include_dtos=True` to include them. The same
payload-validation and session-lifetime requirements as the C++ API apply.

### Scapy: construct an XCP/ETH packet

With the `[scapy]` extra installed:

```python
from scapy.all import IP, UDP
from xcp_dissect.scapy_xcp import XCPConnect, XCPTransport

packet = (
    IP(dst="192.0.2.10") / UDP(sport=12345, dport=5555)
    / XCPTransport(ctr=1) / XCPConnect(mode=0)
)
packet.show2()
```

`XCPTransport` supplies the four-byte little-endian `LEN`/`CTR` header and
fills in the payload length when building a packet. UDP bindings cover ports
5555, 5556, and 5557. When parsing, opcodes `0xFC`–`0xFF` are dispatched as
responses/events by default even though they also represent commands; select
the command class explicitly when direction is known.

### Wireshark: inspect a capture

1. Copy [`wireshark/xcp.lua`](wireshark/xcp.lua) to Wireshark's personal Lua
   plugins directory. Find the exact path under **Help → About Wireshark →
   Folders**.
2. Restart Wireshark or reload Lua plugins with **Ctrl+Shift+L**.
3. Configure the CAN IDs, Ethernet ports, and XCP/ETH header setting in the
   XCP protocol preferences. For Ethernet traffic, use **Decode As** to select
   the XCP dissector if necessary. Filter packets with `xcpmc1`.

The plugin registers UDP and TCP port **17725** and UDP port **5557** at
startup; its direction preferences default to port **5555**. Set the
preferences to match the capture and use **Decode As** for other ports.
The CAN heuristic uses the configured master and slave CAN IDs.

## Protocol coverage

The implementations cover standard XCP commands, positive and negative
responses, events, service requests and DTOs, including calibration/page
switching, DAQ and programming commands. They also contain XCP 1.5 extensions
such as `TIME_CORRELATION_PROPERTIES`, `DTO_CTR_PROPERTIES`, `GET_VERSION` and
DAQ packed mode commands.

`TRANSPORT_LAYER_CMD` includes CAN discovery and DAQ-ID commands and Ethernet
slave discovery and address assignment. Since CAN and Ethernet reuse some
subcommand IDs, the payload dissector uses length and content heuristics to
distinguish them. USB is supported at the payload level when the caller
extracts the XCP bytes; the library does not capture USB traffic.

## Documentation

Detailed guides and API references are maintained in [`docs/`](docs/):

- [Architecture and transports](docs/overview.rst)
- [xcpdump and SocketCAN](docs/xcpdump.rst)
- [C++ library API](docs/libxcpdissect.rst)
- [Python bindings](docs/python.rst)
- [Scapy packet layer](docs/scapy.rst)
- [Wireshark plugin](docs/wireshark.rst)
- [Changelog](docs/changelog.rst)

To build the Sphinx documentation from the repository root:

```bash
python -m pip install -r docs/requirements.txt
sphinx-build -b html docs docs/_build/html
```

Open `docs/_build/html/index.html` in a browser.

## License

Source files specify **GPL-2.0-only OR BSD-3-Clause** in their SPDX headers;
see the individual files for copyright and licensing details.
