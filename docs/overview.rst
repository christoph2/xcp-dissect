Architecture Overview
=====================

The project is composed of five layers that together cover the full spectrum of XCP analysis
workflows — from bare-metal CAN sniffing to GUI packet inspection.

Components
----------

xcpdump (CLI sniffer)
~~~~~~~~~~~~~~~~~~~~~

A **candump**-style command-line tool for Linux/SocketCAN that reads raw CAN frames,
extracts the XCP payload, dissects each frame, and prints a human-readable trace.
See :doc:`xcpdump`.

libxcpdissect (C++17 library)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The dissection engine shared by all other components.  A stateful ``Dissector`` object
accepts raw XCP payload bytes (transport headers already stripped) together with a
direction flag (``COMMAND`` / ``RESPONSE``) and returns a human-readable string.
See :doc:`libxcpdissect`.

xcp-dissect (Python bindings)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

pybind11-based Python extension that exposes the C++ ``Dissector``, ``Direction``, and
``TransportLayer`` types directly to Python.  An optional extra also ships the Scapy layer.
See :doc:`python`.

Scapy XCP layer
~~~~~~~~~~~~~~~~

Pure-Python Scapy ``Packet`` sub-classes for every XCP command and response type.
Useful for crafting test frames, parsing pcap captures, and live sniffing.
See :doc:`scapy`.

Wireshark Lua dissector
~~~~~~~~~~~~~~~~~~~~~~~~

A single Lua file (``wireshark/xcp.lua``) that registers a full XCP protocol dissector
inside Wireshark.  Supports XCP/ETH over UDP/TCP and heuristic XCP/CAN decoding.
See :doc:`wireshark`.

Layer diagram
-------------

::

    ┌──────────────────────────────────────────────────────────┐
    │                      Applications                         │
    │   xcpdump (CLI)   xcp-dissect (Python)     Wireshark      │
    └────────┬──────────────────┬───────────────────┬──────────┘
             │                  │                   │
             ▼                  ▼                   │
    ┌────────────────┐  ┌────────────────┐          │
    │ libxcpdissect  │  │  Scapy layer   │          │
    │   (C++17)      │  │  (Python)      │          │
    └────────────────┘  └────────────────┘          │
                                                    ▼
                                         ┌──────────────────┐
                                         │  xcp.lua plugin  │
                                         │  (Wireshark Lua) │
                                         └──────────────────┘

Transport layers
----------------

All dissection components are transport-agnostic at the XCP payload level.
The following transport layers are supported:

+------------------------------+----------------------------------------------+
| Transport                    | Details                                      |
+==============================+==============================================+
| **CAN / CAN FD**             | ISO 17987-1 — SocketCAN on Linux,            |
|                              | configurable master/slave CAN IDs            |
+------------------------------+----------------------------------------------+
| **Ethernet/UDP**             | ASAM XCP Part 4 — default ports 5555/5556,   |
|                              | multicast port 5557                           |
+------------------------------+----------------------------------------------+
| **Ethernet/TCP**             | ASAM XCP Part 4 — same default port 5555     |
+------------------------------+----------------------------------------------+
| **USB**                      | ASAM XCP Part 5 — transparent once payload   |
|                              | is extracted                                  |
+------------------------------+----------------------------------------------+

XCP version support
-------------------

* **XCP 1.1** — full command/response set (CONNECT through PROGRAM_VERIFY)
* **XCP 1.5 extensions** — TIME_CORRELATION_PROPERTIES, GET_VERSION,
  SET/GET_DAQ_PACKED_MODE, DTO_CTR_PROPERTIES, EV_TIME_SYNC (3-way format),
  Level-1 sub-command dispatch

.. note::

   The library operates on raw XCP payload bytes.  Callers are responsible for
   stripping the transport-layer header (CAN DLC, USB transfer header, or the
   4-byte XCP/ETH ``LEN + CTR`` prefix) before passing data to the dissector.
