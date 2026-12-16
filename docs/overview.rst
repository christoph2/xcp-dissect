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

Transport-layer sub-commands
----------------------------

The ``TRANSPORT_LAYER_CMD`` opcode (``0xF2``) carries transport-specific
sub-commands whose semantics differ between CAN and Ethernet.  The library
dissects the following sub-commands:

**CAN sub-commands**

.. list-table::
   :header-rows: 1
   :widths: 15 15 70

   * - Sub-code
     - Mnemonic
     - Description
   * - ``0xFF``
     - GET_SLAVE_ID
     - Discover CAN slaves.  The master broadcasts a frame containing the
       ASCII pattern ``XCP`` (bytes 2–4) with a *mode* byte (0 = identify by
       echo, 1 = confirm by inverse echo).  A slave that recognises the
       pattern replies with the same echo or the inverse pattern
       ``0xA7 0xBC 0xAF``, optionally followed by its CMD/STIM CAN
       identifier.
   * - ``0xFE``
     - GET_DAQ_ID
     - Retrieve the CAN identifier assigned to a DAQ list.  The request
       carries a 16-bit *daqListNumber*; the positive response returns a
       *canIdFixed* flag and the 32-bit CAN identifier.
   * - ``0xFD``
     - SET_DAQ_ID
     - Assign a CAN identifier to a DAQ list.  The request carries the
       16-bit *daqListNumber* and the 32-bit *canId*.

**Ethernet sub-commands**

.. list-table::
   :header-rows: 1
   :widths: 15 15 70

   * - Sub-code
     - Mnemonic
     - Description
   * - ``0xFF``
     - GET_SLAVE_ID
     - Discover Ethernet slaves via IPv4 multicast.  The master sends a
       UDP datagram to the well-known multicast group **239.255.0.0** on
       port **5556**.  Each reachable slave responds with its IPv4 address,
       port, protocol status, and available resources.
   * - ``0xFD``
     - GET_SLAVE_ID_EXTENDED
     - Extended Ethernet slave detection.  Identical multicast mechanism
       as GET_SLAVE_ID, but the response additionally includes the slave's
       6-byte MAC address and identification-type information.
   * - ``0xFC``
     - SET_SLAVE_IP_ADDRESS
     - Assign an IP address to an Ethernet slave.  The request carries
       multicast parameters, the target MAC address (6 bytes), and the new
       IPv4 address.  The response contains a status code (valid /
       activating / manual action required) and an optional MAC echo.

.. note::

   Sub-codes ``0xFF`` and ``0xFD`` are reused across CAN and Ethernet with
   different semantics.  The library disambiguates them by payload size and
   content: CAN GET_SLAVE_ID frames are ≤ 8 bytes or contain the ASCII
   ``XCP`` marker at bytes 2–4, while Ethernet payloads are ≥ 21 bytes.
   See :doc:`libxcpdissect` for details on the heuristic.

XCP version support
-------------------

* **XCP 1.1** — full command/response set (CONNECT through PROGRAM_VERIFY)
* **XCP 1.5 extensions** — TIME_CORRELATION_PROPERTIES, GET_VERSION,
  SET/GET_DAQ_PACKED_MODE, DTO_CTR_PROPERTIES, EV_TIME_SYNC (3-way format),
  Level-1 sub-command dispatch
* **Transport-layer sub-commands** — TRANSPORT_LAYER_CMD (``0xF2``)
  sub-commands for CAN (GET_SLAVE_ID, GET_DAQ_ID, SET_DAQ_ID) and Ethernet
  (GET_SLAVE_ID, GET_SLAVE_ID_EXTENDED, SET_SLAVE_IP_ADDRESS), with
  automatic CAN/ETH disambiguation; error codes ERR_SUBCMD_UNKNOWN
  (``0x34``) and ERR_TIMECORR_STATE_CHANGE (``0x35``)

.. note::

   The library operates on raw XCP payload bytes.  Callers are responsible for
   stripping the transport-layer header (CAN DLC, USB transfer header, or the
   4-byte XCP/ETH ``LEN + CTR`` prefix) before passing data to the dissector.
