Scapy XCP Layer
================

The ``xcp_dissect.scapy_xcp`` module provides Scapy ``Packet`` sub-classes for every
XCP command, response, event, and service-request type.  Together they enable:

* **Packet crafting** — build arbitrarily complex XCP/ETH frames with Scapy's ``/`` operator
* **Parsing** — feed raw bytes directly into any XCP class for structured field access
* **pcap reading** — load Wireshark/tcpdump captures and filter XCP packets
* **Live capture** — sniff XCP/UDP traffic on a live interface
* **Hybrid workflows** — use Scapy classes for frame building and the C++ ``Dissector``
  for human-readable annotation in the same script

Prerequisites
-------------

* ``xcp-dissect`` package installed (see :doc:`python`)
* ``scapy >= 2.5``

.. code-block:: bash

   pip install "xcp-dissect[scapy]"
   # or separately:
   pip install scapy

Transport header format
-----------------------

XCP/ETH frames carry a 4-byte little-endian transport header before the XCP payload:

.. code-block:: text

   ┌──────────┬──────────┬───────────────────┐
   │ LEN [2]  │ CTR [2]  │  XCP payload ...  │
   └──────────┴──────────┴───────────────────┘
   (all fields little-endian, per ASAM spec)

``XCPTransport`` models this header.  Its ``len`` field is auto-filled by Scapy.

.. note::

   **0xFF ambiguity**: The byte ``0xFF`` is the opcode for the CONNECT command *and*
   the positive-response status byte.  Direction (``dport`` vs ``sport`` == 5555) is
   the disambiguator.  The Scapy layer auto-dispatches on direction when reading live
   traffic; for crafted packets you select the class explicitly.

Available packet classes
------------------------

Transport
~~~~~~~~~

``XCPTransport`` — 4-byte XCP/ETH header (``len``, ``ctr``)

Envelope classes (direction-level dispatch)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* ``XCPCommand`` — generic command wrapper (master→slave, opcodes 0xC0–0xFF)
* ``XCPPositiveResponse`` — positive response (slave→master, first byte 0xFF)
* ``XCPNegativeResponse`` — negative/error response (first byte 0xFE)
* ``XCPEvent`` — asynchronous event packet (first byte 0xFD)
* ``XCPServiceRequest`` — service request (first byte 0xFC)

Specific command classes
~~~~~~~~~~~~~~~~~~~~~~~~

Standard commands (XCP 1.1):

``XCPConnect``, ``XCPDisconnect``, ``XCPGetStatus``, ``XCPSynch``,
``XCPGetCommModeInfo``, ``XCPGetId``, ``XCPSetRequest``, ``XCPGetSeed``,
``XCPUnlock``, ``XCPSetMTA``, ``XCPUpload``, ``XCPShortUpload``,
``XCPBuildChecksum``, ``XCPTransportLayerCmd``, ``XCPUserCmd``,
``XCPDownload``, ``XCPDownloadNext``, ``XCPDownloadMax``, ``XCPShortDownload``,
``XCPModifyBits``, ``XCPSetCalPage``, ``XCPGetCalPage``,
``XCPGetPagProcessorInfo``, ``XCPGetSegmentInfo``, ``XCPGetPageInfo``,
``XCPSetSegmentMode``, ``XCPGetSegmentMode``, ``XCPCopyCalPage``,
``XCPClearDaqList``, ``XCPSetDaqPtr``, ``XCPWriteDaq``, ``XCPSetDaqListMode``,
``XCPGetDaqListMode``, ``XCPStartStopDaqList``, ``XCPStartStopSynch``,
``XCPGetDaqClock``, ``XCPReadDaq``, ``XCPGetDaqProcessorInfo``,
``XCPGetDaqResolutionInfo``, ``XCPGetDaqListInfo``, ``XCPGetDaqEventInfo``,
``XCPFreeDaq``, ``XCPAllocDaq``, ``XCPAllocOdt``, ``XCPAllocOdtEntry``,
``XCPProgramStart``, ``XCPProgramClear``, ``XCPProgram``, ``XCPProgramReset``,
``XCPGetPgmProcessorInfo``, ``XCPGetSectorInfo``, ``XCPProgramPrepare``,
``XCPProgramFormat``, ``XCPProgramNext``, ``XCPProgramMax``, ``XCPProgramVerify``,
``XCPWriteDaqMultiple``

XCP 1.5 Level-1 commands:

``XCPLevel1Cmd``, ``XCPGetVersion``, ``XCPTimeCorrelationProperties``,
``XCPDtoCtrProperties``, ``XCPSetDaqPackedMode``, ``XCPGetDaqPackedMode``

CAN transport-layer sub-commands
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``XCPGetSlaveIdCan``, ``XCPGetSlaveIdCanEchoResponse``,
``XCPGetSlaveIdCanInverseResponse``, ``XCPGetDaqId``, ``XCPGetDaqIdResponse``,
``XCPSetDaqId``

Ethernet transport-layer sub-commands
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``XCPGetSlaveIdEth``, ``XCPGetSlaveIdEthResponse``,
``XCPGetSlaveIdExtended``, ``XCPGetSlaveIdExtendedResponse``,
``XCPSetSlaveIpAddress``, ``XCPSetSlaveIpAddressResponse``,
``XCPSetSlaveIpAddressNegResponse``

Response helpers:

``XCPConnectResponse``, ``XCPGetStatusResponse``

Constants
~~~~~~~~~

``XCP_ERROR_CODES`` — ``dict`` mapping error byte → name (e.g. ``0x20: "CMD_UNKNOWN"``,
``0x34: "SUBCMD_UNKNOWN"``, ``0x35: "TIMECORR_STATE_CHANGE"``)

``XCP_EVENT_CODES`` — ``dict`` mapping event byte → name (e.g. ``0x08: "EV_TIME_SYNC"``)

``XCP_UDP_PORT`` — default XCP/ETH UDP port (``5555``)

Tutorial
--------

1. Crafting packets
~~~~~~~~~~~~~~~~~~~~

.. code-block:: python

   from xcp_dissect.scapy_xcp import XCPTransport, XCPConnect, XCPSetMTA, XCPUpload

   # CONNECT — normal mode (0 = NORMAL)
   connect_pkt = XCPTransport() / XCPConnect(mode=0)
   connect_pkt.show()

   # SET_MTA then UPLOAD
   set_mta = XCPTransport(ctr=1) / XCPSetMTA(address=0x0800_0000, address_extension=0)
   upload  = XCPTransport(ctr=2) / XCPUpload(num_elements=8)

   # Build a full IP/UDP/XCP stack
   from scapy.all import IP, UDP
   full = (
       IP(dst="192.168.1.10")
       / UDP(sport=12345, dport=5555)
       / XCPTransport(ctr=42)
       / XCPConnect(mode=0)
   )
   full.show2()

2. Parsing raw bytes
~~~~~~~~~~~~~~~~~~~~~

.. code-block:: python

   from xcp_dissect.scapy_xcp import XCPTransport

   raw_frame = bytes([
       0x02, 0x00,   # len = 2  (little-endian)
       0x00, 0x00,   # ctr = 0
       0xFF, 0x00,   # XCP payload: CONNECT, mode = NORMAL
   ])
   frame = XCPTransport(raw_frame)
   frame.show()

   # Access the raw XCP payload for the C++ Dissector
   xcp_payload = bytes(frame.payload)
   print(xcp_payload.hex())   # ff00

3. Reading a pcap file
~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: python

   from scapy.all import rdpcap, UDP
   from xcp_dissect.scapy_xcp import XCPTransport
   from xcp_dissect import Dissector, Direction

   pkts = rdpcap("xcp_capture.pcap")
   xcp_pkts = [p for p in pkts if XCPTransport in p]
   print(f"Found {len(xcp_pkts)} XCP packets")

   d = Dissector()
   for p in xcp_pkts[:20]:
       direction = Direction.COMMAND if p[UDP].dport == 5555 else Direction.RESPONSE
       xcp_payload = bytes(p[XCPTransport].payload)
       print(d.dissect(xcp_payload, direction))

4. Live sniffing
~~~~~~~~~~~~~~~~~

.. code-block:: python

   from scapy.all import sniff, UDP
   from xcp_dissect.scapy_xcp import XCPTransport, XCP_UDP_PORT
   from xcp_dissect import Dissector, Direction

   d = Dissector()

   def handle(pkt):
       if XCPTransport not in pkt:
           return
       direction = Direction.COMMAND if pkt[UDP].dport == XCP_UDP_PORT else Direction.RESPONSE
       payload   = bytes(pkt[XCPTransport].payload)
       print(d.dissect(payload, direction))

   # Requires root / CAP_NET_RAW
   sniff(filter=f"udp port {XCP_UDP_PORT}", prn=handle, store=False)

.. warning::

   Live sniffing with Scapy requires root privileges (or ``CAP_NET_RAW``) on Linux.

5. Combining with the C++ Dissector
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Use Scapy classes to build packets programmatically and the C++ ``Dissector`` to
produce readable annotation — the best of both worlds:

.. code-block:: python

   from xcp_dissect.scapy_xcp import (
       XCPTransport, XCPFreeDaq, XCPAllocDaq, XCPAllocOdt,
       XCPAllocOdtEntry, XCPSetDaqPtr, XCPWriteDaq,
       XCPSetDaqListMode, XCPStartStopDaqList, XCPStartStopSynch,
   )
   from xcp_dissect import Dissector, Direction

   d = Dissector()

   daq_packets = [
       XCPTransport(ctr=10) / XCPFreeDaq(),
       XCPTransport(ctr=11) / XCPAllocDaq(daq_count=2),
       XCPTransport(ctr=12) / XCPAllocOdt(daq_list_number=0, odt_count=1),
       XCPTransport(ctr=13) / XCPAllocOdtEntry(
           daq_list_number=0, odt_number=0, odt_entries_count=3),
       XCPTransport(ctr=14) / XCPSetDaqPtr(
           daq_list_number=0, odt_number=0, odt_entry_number=0),
       XCPTransport(ctr=15) / XCPWriteDaq(
           bit_offset=0xFF, size_of_element=4, address=0x2000_1000),
       XCPTransport(ctr=16) / XCPSetDaqListMode(
           mode=0x10, daq_list_number=0, event_channel_number=1,
           transmission_rate_prescaler=1, daq_list_priority=0),
       XCPTransport(ctr=17) / XCPStartStopDaqList(mode="SELECT", daq_list_number=0),
       XCPTransport(ctr=18) / XCPStartStopSynch(mode="START_SELECTED"),
   ]

   for pkt in daq_packets:
       cmd_bytes = bytes(pkt.payload)
       print(f"ctr={pkt.ctr:3d}  {d.dissect(cmd_bytes, Direction.COMMAND)}")

6. CAN slave discovery (broadcast)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Use ``XCPGetSlaveIdCan`` with ``mode=0`` to send a broadcast echo request on
the CAN bus.  Every XCP slave that recognises the ``X``, ``C``, ``P`` ASCII
pattern will reply with an echo response containing its CMD/STIM CAN
identifier.

.. code-block:: python

   from xcp_dissect.scapy_xcp import XCPGetSlaveIdCan, XCPGetSlaveIdCanEchoResponse

   # Craft a CAN GET_SLAVE_ID broadcast (identify by echo)
   cmd = XCPGetSlaveIdCan(mode=0)
   cmd.show()

   # Parse an echo response
   raw_resp = bytes([0xFF, 0x58, 0x43, 0x50, 0xE0, 0x07, 0x00, 0x00])
   resp = XCPGetSlaveIdCanEchoResponse(raw_resp)
   print(f"CAN ID for CMD/STIM: 0x{resp.can_id_cmd_stim:08X}")

To confirm a specific slave, send a second frame with ``mode=1``
(confirm by inverse echo) and parse the result with
``XCPGetSlaveIdCanInverseResponse``.

7. Ethernet slave discovery (multicast)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

XCP/ETH slaves can be discovered by sending a ``GET_SLAVE_ID`` sub-command to
the well-known multicast group ``239.255.0.0`` on UDP port **5556**.  Scapy
makes it straightforward to build the full IP/UDP/XCP stack:

.. code-block:: python

   from scapy.all import IP, UDP
   from xcp_dissect.scapy_xcp import XCPTransport, XCPGetSlaveIdEth

   # Build multicast GET_SLAVE_ID for Ethernet
   discover = (
       IP(dst="239.255.0.0")
       / UDP(dport=5556)
       / XCPTransport(ctr=0)
       / XCPGetSlaveIdEth(
           port=5557,
           mcast_ip_1=239, mcast_ip_2=255, mcast_ip_3=0, mcast_ip_4=1,
           ip_version=0,
       )
   )
   discover.show2()

Each responding slave returns an ``XCPGetSlaveIdEthResponse`` containing its
IP address, port, status flags, and an identification string.

To assign an IP address to a slave identified by its MAC address, use
``XCPSetSlaveIpAddress``:

.. code-block:: python

   from xcp_dissect.scapy_xcp import XCPTransport, XCPSetSlaveIpAddress

   assign = (
       XCPTransport(ctr=1)
       / XCPSetSlaveIpAddress(
           port=5555,
           mcast_ip_1=239, mcast_ip_2=255, mcast_ip_3=0, mcast_ip_4=1,
           mode=0,
           mac_1=0x00, mac_2=0x1A, mac_3=0x2B,
           mac_4=0x3C, mac_5=0x4D, mac_6=0x5E,
           assigned_ip_1=192, assigned_ip_2=168,
           assigned_ip_3=1, assigned_ip_4=100,
       )
   )
   assign.show()
