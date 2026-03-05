xcp-dissect — Python Bindings
==============================

**xcp-dissect** is a pybind11-based Python extension that exposes the :doc:`libxcpdissect`
C++17 engine directly to Python.  It provides the same ``Dissector``, ``Direction``, and
``TransportLayer`` types with a Pythonic interface.

An optional ``[scapy]`` extra also installs the :doc:`Scapy XCP layer <scapy>`.

Prerequisites
-------------

* Python ≥ 3.8
* C++17 compiler (GCC ≥ 7, Clang ≥ 5, MSVC ≥ 19.14)
* CMake ≥ 3.16
* pybind11 (installed automatically as a build dependency)

Installation
------------

.. code-block:: bash

   # Core package only
   pip install .

   # With optional Scapy layer
   pip install ".[scapy]"

From PyPI (when published):

.. code-block:: bash

   pip install xcp-dissect
   pip install "xcp-dissect[scapy]"

Quick start
-----------

.. code-block:: python

   from xcp_dissect import Direction, Dissector

   d = Dissector()

   # Master sends CONNECT
   print(d.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
   # -> CONNECT(mode = NORMAL)

   # Slave responds
   print(d.dissect(bytes([0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00]),
                   Direction.RESPONSE))
   # <- OK(resources = { CAL_PAG DAQ }, ...)

API reference
-------------

``Direction``
~~~~~~~~~~~~~

An enum controlling how the XCP payload byte is interpreted.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Member
     - Meaning
   * - ``Direction.COMMAND``
     - Master → Slave frame (CMD or STIM)
   * - ``Direction.RESPONSE``
     - Slave → Master frame (RES, ERR, EV, SERV, or DTO)

``TransportLayer``
~~~~~~~~~~~~~~~~~~

Informational enum identifying the physical transport.  Accepted by some diagnostic
helpers but not required for basic ``dissect()`` calls.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Member
     - Meaning
   * - ``TransportLayer.CAN``
     - XCP on CAN / CAN FD (ISO 17987-1)
   * - ``TransportLayer.USB``
     - XCP on USB (ASAM XCP Part 5)
   * - ``TransportLayer.ETH``
     - XCP on Ethernet/UDP (ASAM XCP Part 4)

``Dissector``
~~~~~~~~~~~~~

.. code-block:: python

   class Dissector:
       def __init__(self) -> None: ...

       def dissect(
           self,
           payload: bytes,
           direction: Direction,
           include_dtos: bool = False,
       ) -> str: ...

Constructor
^^^^^^^^^^^

``Dissector()`` — creates a new stateful dissector session.  **One instance per XCP
session** is required so that request/response correlation (tracking the last command
opcode) works correctly.

``dissect(payload, direction, include_dtos=False)``
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Dissect one XCP frame and return a human-readable description.

.. list-table::
   :header-rows: 1
   :widths: 20 15 65

   * - Parameter
     - Type
     - Description
   * - ``payload``
     - ``bytes``
     - Raw XCP bytes, transport header already stripped.
   * - ``direction``
     - ``Direction``
     - ``COMMAND`` or ``RESPONSE``.
   * - ``include_dtos``
     - ``bool``
     - When ``True``, DTO / DAQ response frames are decoded.

Returns a ``str`` with **no trailing newline**.

.. warning::

   The ``Dissector`` is **not thread-safe**.  Use one instance per thread.

Tutorial — CONNECT → GET_ID → SET_MTA → UPLOAD
------------------------------------------------

The example below walks through a typical calibration session start-up.

.. code-block:: python

   from xcp_dissect import Direction, Dissector

   d = Dissector()

   # ── CONNECT sequence ────────────────────────────────────────────────────────
   print(d.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
   # -> CONNECT(mode = NORMAL)

   print(d.dissect(bytes([0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00]),
                   Direction.RESPONSE))
   # <- OK(resources = { CAL_PAG DAQ }, commModeBasic = { INTEL BYTE },
   #       maxCto=8, maxDto=8, protocolLayerVersion=1, transportLayerVersion=0)

   # ── GET_STATUS ───────────────────────────────────────────────────────────────
   print(d.dissect(bytes([0xFD]), Direction.COMMAND))
   # -> GET_STATUS()

   print(d.dissect(bytes([0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]),
                   Direction.RESPONSE))
   # <- OK(sessionStatus = { }, protected = { }, sessionConfigurationId = 0)

   # ── SET_MTA then UPLOAD ──────────────────────────────────────────────────────
   frames = [
       # SET_MTA: address=0x20004000, extension=0
       (bytes([0xF6, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x20]),
        Direction.COMMAND),
       # Positive response
       (bytes([0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        Direction.RESPONSE),
       # UPLOAD 4 elements
       (bytes([0xF5, 0x04]), Direction.COMMAND),
       # Data: 0xDEADBEEF
       (bytes([0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]), Direction.RESPONSE),
   ]

   for payload, direction in frames:
       result = d.dissect(payload, direction)
       if result:
           print(result)

   # ── Error handling ───────────────────────────────────────────────────────────
   d_err = Dissector()
   d_err.dissect(bytes([0xFF]), Direction.COMMAND)   # CONNECT
   print(d_err.dissect(bytes([0xFE, 0x20]), Direction.RESPONSE))
   # <- ERROR(CMD_UNKNOWN)

.. tip::

   Check ``xcp_dissect.HAS_SCAPY`` at runtime to determine whether the optional
   Scapy layer was successfully imported::

       import xcp_dissect
       if xcp_dissect.HAS_SCAPY:
           from xcp_dissect.scapy_xcp import XCPTransport, XCPConnect
