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

Response helpers:

``XCPConnectResponse``, ``XCPGetStatusResponse``

Constants
~~~~~~~~~

``XCP_ERROR_CODES`` — ``dict`` mapping error byte → name (e.g. ``0x20: "CMD_UNKNOWN"``)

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
