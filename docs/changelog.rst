Changelog
=========

All notable changes to this project are documented here.

v1.5 — Scapy XCP layer & full C++/Lua synchronization
-------------------------------------------------------

* Added ``xcp_dissect.scapy_xcp`` — complete Scapy packet layer with classes for all
  ~50 XCP commands and their responses (``XCPConnect``, ``XCPSetMTA``, ``XCPWriteDaq``, …)
* Added ``XCPTransport`` Scapy class for the 4-byte XCP/ETH transport header
* Added ``XCP_ERROR_CODES`` and ``XCP_EVENT_CODES`` constant dictionaries
* Synchronized the C++17 dissector and Lua dissector: 42 bug-fixes and corner-case
  improvements across both implementations
* Added ``[scapy]`` pip extra for optional Scapy dependency
* Extended ``python/tools/scapy_example.py`` demonstrating all seven usage patterns

v1.4 — XCP 1.5 extensions
--------------------------

* Added ``TIME_CORRELATION_PROPERTIES`` command and sub-command dispatch
* Added ``GET_VERSION`` Level-1 sub-command (opcode ``0xC0/0x00``)
* Added ``SET_DAQ_PACKED_MODE`` / ``GET_DAQ_PACKED_MODE`` Level-1 sub-commands
* Added ``DTO_CTR_PROPERTIES`` command
* Added ``EV_TIME_SYNC`` decoding in all three payload formats
  (legacy / extended-restricted / extended-all)
* Wireshark Lua dissector updated to match all XCP 1.5 changes
* ``Dissector::response_fmt_`` and ``max_cto_`` state fields added for 1.5 correlation

v1.3 — Wireshark Lua dissector
-------------------------------

* Added ``wireshark/xcp.lua`` — full conversation-aware Wireshark dissector
* Supports XCP/ETH over UDP and TCP (configurable port, default 5555)
* Heuristic XCP/CAN detection with configurable master/slave CAN IDs
* Byte-order awareness from ``CONNECT`` response ``COMM_MODE_BASIC``
* ``GET_ID`` string decoding with ``UPLOAD`` continuation support
* Multicast port 5557 support for ``GET_DAQ_CLOCK_MULTICAST``

v1.2 — Python bindings
-----------------------

* Added ``python/`` sub-package: pybind11-based ``xcp-dissect`` Python extension
* Exports ``Dissector``, ``Direction``, and ``TransportLayer`` to Python
* Added ``python/tools/example.py`` demonstrating the Python API
* Requires Python ≥ 3.8, C++17 compiler, CMake ≥ 3.16

v1.1 — C++17 library (libxcpdissect)
--------------------------------------

* Extracted the dissection engine into a reusable C++17 shared/static library
* Public API: ``xcp::Dissector``, ``xcp::Direction``, ``xcp::TransportLayer``, ``xcp::ByteView``
* CMake build system with ``add_subdirectory`` and pkg-config support
* Full XCP 1.1 command/response coverage
* Request/response correlation via ``service_request_`` state

v1.0 — xcpdump (Linux/SocketCAN)
---------------------------------

* Initial release: ``xcpdump`` — candump-like XCP sniffer for Linux/SocketCAN
* Command-line options: ``-m`` (master ID), ``-s`` (slave ID), ``-d`` (DTOs),
  ``-c`` (colour), ``-t`` (timestamp format)
* Derived from ``isotpdump`` from linux-can/can-utils
* Build via ``make`` / ``sudo make install``
