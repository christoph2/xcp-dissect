Wireshark Lua Dissector
========================

``wireshark/xcp.lua`` is a full Wireshark protocol dissector for ASAM MCD-1 XCP written
in Lua.  It integrates into the Wireshark GUI so you can inspect, filter, and follow XCP
conversations without any external tools.

Installation
------------

Copy ``wireshark/xcp.lua`` to Wireshark's personal Lua plugins directory, then restart
Wireshark or reload plugins with :kbd:`Ctrl+Shift+L`.

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Platform
     - Plugins directory
   * - **Windows**
     - ``%APPDATA%\Wireshark\plugins\``
   * - **Linux**
     - ``~/.config/wireshark/plugins/``
   * - **macOS**
     - ``~/Library/Application Support/Wireshark/plugins/``

.. code-block:: bash

   # Linux / macOS one-liner
   mkdir -p ~/.config/wireshark/plugins
   cp wireshark/xcp.lua ~/.config/wireshark/plugins/

Filtering in Wireshark
----------------------

Use ``xcpmc1`` as the display-filter protocol name:

.. code-block:: text

   xcpmc1                  # show all XCP frames
   xcpmc1.cmd == 0xFF      # CONNECT commands only
   xcpmc1.response == 0xFE # negative responses only

Supported transports
--------------------

+------------------------------+---------------------------------------------------+
| Transport                    | Details                                           |
+==============================+===================================================+
| **XCP/ETH over UDP**         | Default port **5555** (unicast), configurable     |
|                              | via preferences; multicast port **5557**;         |
|                              | slave-discovery multicast port **5556**            |
+------------------------------+---------------------------------------------------+
| **XCP/ETH over TCP**         | Default port **5555**, configurable               |
+------------------------------+---------------------------------------------------+
| **XCP/CAN**                  | Heuristic detection + configurable master/slave   |
|                              | CAN IDs in preferences                            |
+------------------------------+---------------------------------------------------+

Protocol preferences
--------------------

Open *Edit → Preferences → Protocols → xcpmc1* to configure:

.. list-table::
   :header-rows: 1
   :widths: 30 15 55

   * - Preference
     - Default
     - Description
   * - Master CAN-ID
     - ``0x7E0``
     - CAN-ID used by the XCP master (tool)
   * - Slave CAN-ID
     - ``0x7E1``
     - CAN-ID used by the XCP slave (ECU)
   * - UDP port
     - ``5555``
     - UDP port for XCP on Ethernet
   * - TCP port
     - ``5555``
     - TCP port for XCP on Ethernet
   * - XCP/ETH transport header
     - ``true``
     - Strip the 4-byte ``LEN + CTR`` transport header before dissecting
   * - Multicast port
     - ``5557``
     - UDP port for multicast traffic (``GET_DAQ_CLOCK_MULTICAST``, ``GET_SLAVE_ID``)

Features
--------

.. image:: wireshark_screenshot.png
   :alt: Wireshark showing XCP/ETH traffic with detailed field dissection
   :width: 100%

*Wireshark dissecting XCP/ETH traffic on the loopback interface — the packet tree
shows all fields of a GET_DAQ_RESOLUTION_INFO positive response.*

Full XCP 1.1 + 1.5 dissection
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Every standard XCP 1.1 command (``CONNECT`` through ``PROGRAM_VERIFY``) and its positive
response is decoded with named fields.  XCP 1.5 extensions are also supported:

* ``TIME_CORRELATION_PROPERTIES`` (sub-command dispatch)
* ``GET_VERSION`` (Level-1 sub-command ``0xC0/0x00``)
* ``SET_DAQ_PACKED_MODE`` / ``GET_DAQ_PACKED_MODE``
* ``DTO_CTR_PROPERTIES``
* ``EV_TIME_SYNC`` in all three payload formats (legacy, extended-restricted, extended-all)

Byte-order awareness
~~~~~~~~~~~~~~~~~~~~~

The dissector reads the **COMM_MODE_BASIC** byte from the first ``CONNECT`` positive
response (byte 2) and applies Intel (little-endian) or Motorola (big-endian) byte order
to all subsequent multi-byte fields for the rest of the session.

Conversation-aware CMD/RES correlation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Each UDP/TCP stream is tracked as an independent XCP session.  The dissector remembers
the last command opcode so it can correctly interpret the matching positive response
(e.g. distinguishing a ``CONNECT`` response from a ``GET_STATUS`` response, both of
which start with ``0xFF``).

GET_ID string decoding + UPLOAD continuation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When a ``GET_ID`` response indicates that the identification string is returned via
UPLOAD (``mode`` bit 0 set), the dissector automatically decodes the following ``UPLOAD``
response payload as a UTF-8 string and annotates it in the packet tree.

EV_TIME_SYNC 3-way format
~~~~~~~~~~~~~~~~~~~~~~~~~~

``EV_TIME_SYNC`` asynchronous events are decoded according to the three payload formats
introduced in XCP 1.5:

* **Legacy** — 8-byte timestamp
* **Extended-restricted** — slave timestamp + XCP cluster identifier
* **Extended-all** — slave timestamp + ECU timestamp + XCP cluster identifier

Transport-layer sub-commands (CAN + Ethernet)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The dissector decodes all transport-specific sub-commands under ``TRANSPORT_LAYER_CMD``
(opcode ``0xF2``):

.. list-table::
   :header-rows: 1
   :widths: 15 25 60

   * - Sub-code
     - Mnemonic
     - Description
   * - ``0xFF``
     - GET_SLAVE_ID
     - **CAN**: slave discovery via echo / inverse echo pattern.
       **ETH**: multicast slave detection on 239.255.0.0:5556.
   * - ``0xFE``
     - GET_DAQ_ID
     - **CAN only**: retrieve the CAN identifier assigned to a DAQ list.
   * - ``0xFD``
     - SET_DAQ_ID / GET_SLAVE_ID_EXTENDED
     - **CAN**: assign a CAN identifier to a DAQ list.
       **ETH**: extended multicast slave detection with MAC address and
       identification types.
   * - ``0xFC``
     - SET_SLAVE_IP_ADDRESS
     - **ETH only**: assign an IPv4 address to a slave identified by MAC.
   * - ``0xFA``
     - GET_DAQ_CLOCK_MULTICAST
     - **ETH only**: retrieve slave timestamp via multicast (XCP 1.5).

The dissector disambiguates CAN from Ethernet sub-commands by examining the
payload size and content.  Responses are correctly correlated with the
preceding command via the conversation-tracking mechanism.

Known limitations
-----------------

.. note::

   The Lua dissector API in Wireshark does not support multi-segment TCP reassembly in
   the same way as C-based dissectors.  Very large ``GET_ID`` uploads that span multiple
   TCP segments may not be fully reassembled.  Use the Python :doc:`Scapy layer <scapy>`
   or the :doc:`C++ library <libxcpdissect>` for offline analysis of such captures.
