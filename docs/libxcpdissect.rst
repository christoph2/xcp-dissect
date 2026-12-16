libxcpdissect — C++17 Library
==============================

**libxcpdissect** is the transport-agnostic dissection engine at the heart of the project.
It accepts raw XCP payload bytes (no transport header) and a direction flag and returns
a human-readable, annotated string describing the frame contents.

The library is written in C++17 and has no dependencies beyond the standard library.

.. note::

   A single ``Dissector`` instance must be reused for the full lifetime of one XCP
   session.  It maintains internal state (last issued command opcode, byte order,
   GET_ID upload continuation, etc.) that is required to correctly interpret
   response frames.

Prerequisites
-------------

* C++17-capable compiler (GCC ≥ 7, Clang ≥ 5, MSVC ≥ 19.14)
* CMake ≥ 3.16

Building
--------

From the repository root:

.. code-block:: bash

   cmake -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build

The build produces ``libxcpdissect.a`` (static) and/or ``libxcpdissect.so`` (shared),
depending on your CMake configuration.

Integrating into your project
------------------------------

Via ``add_subdirectory``
~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: cmake

   add_subdirectory(path/to/xcpdump/lib xcpdissect)
   target_link_libraries(my_target PRIVATE xcpdissect)

Via pkg-config (after ``sudo make install``)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: cmake

   find_package(PkgConfig REQUIRED)
   pkg_check_modules(XCPDISSECT REQUIRED xcpdissect)
   target_include_directories(my_target PRIVATE ${XCPDISSECT_INCLUDE_DIRS})
   target_link_libraries(my_target PRIVATE ${XCPDISSECT_LIBRARIES})

Public API
----------

Header: ``lib/xcpdissect.hpp``, namespace ``xcp``

``enum class Direction``
~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: cpp

   enum class Direction : uint8_t {
       COMMAND,   // Master → Slave: CMD or STIM
       RESPONSE,  // Slave  → Master: RES, ERR, EV, SERV, or DTO
   };

``enum class TransportLayer``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: cpp

   enum class TransportLayer : uint8_t {
       CAN,  // XCP on CAN / CAN FD (ISO 17987-1)
       USB,  // XCP on USB            (ASAM XCP Part 5)
       ETH,  // XCP on Ethernet/UDP   (ASAM XCP Part 4)
   };

``struct ByteView``
~~~~~~~~~~~~~~~~~~~~

A non-owning, read-only view over a contiguous byte buffer — compatible with C++17.
In C++20 it can be replaced by ``std::span<const uint8_t>``.

.. code-block:: cpp

   struct ByteView {
       const uint8_t* data{nullptr};
       std::size_t    size{0};

       constexpr ByteView() = default;
       constexpr ByteView(const uint8_t* d, std::size_t s);

       constexpr uint8_t   operator[](std::size_t i) const;
       constexpr bool      empty()                   const;
       constexpr ByteView  subspan(std::size_t offset) const;
   };

``class Dissector``
~~~~~~~~~~~~~~~~~~~~

.. code-block:: cpp

   class Dissector {
   public:
       Dissector() = default;

       std::string dissect(ByteView payload,
                           Direction direction,
                           bool include_dtos = false);
   };

``dissect()`` parameters
^^^^^^^^^^^^^^^^^^^^^^^^^

.. list-table::
   :header-rows: 1
   :widths: 20 15 65

   * - Parameter
     - Type
     - Description
   * - ``payload``
     - ``ByteView``
     - Raw XCP bytes with transport header already stripped.
   * - ``direction``
     - ``Direction``
     - ``COMMAND`` for master→slave frames, ``RESPONSE`` for slave→master.
   * - ``include_dtos``
     - ``bool``
     - When ``true``, DTO / DAQ data frames in responses are decoded.
       Defaults to ``false``.

The method returns a human-readable ``std::string`` with **no trailing newline**.

.. warning::

   ``Dissector`` is **not thread-safe**.  Use one instance per thread or protect
   access with a mutex.

Code example
------------

.. code-block:: cpp

   #include "xcpdissect.hpp"
   #include <iostream>

   int main() {
       xcp::Dissector d;

       // Master sends CONNECT (normal mode)
       uint8_t connect[] = {0xFF, 0x00};
       std::cout << d.dissect({connect, 2}, xcp::Direction::COMMAND) << "\n";
       // Output: CONNECT(mode = NORMAL)

       // Slave replies: resources=CAL_PAG+DAQ, INTEL byte order, maxCto=8, maxDto=8
       uint8_t response[] = {0xFF, 0x05, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00};
       std::cout << d.dissect({response, 8}, xcp::Direction::RESPONSE) << "\n";
       // Output: OK(resources = { CAL_PAG DAQ }, ...)

       // Simulate an error response to an unknown command
       xcp::Dissector d2;
       uint8_t err[] = {0xFE, 0x20};
       std::cout << d2.dissect({err, 2}, xcp::Direction::RESPONSE) << "\n";
       // Output: ERROR(CMD_UNKNOWN)

       return 0;
   }

Compile with:

.. code-block:: bash

   g++ -std=c++17 -I path/to/lib example.cpp -L path/to/build -lxcpdissect -o example

Transport-layer sub-command dissection
--------------------------------------

``TRANSPORT_LAYER_CMD`` (opcode ``0xF2``) carries transport-specific
sub-commands whose wire format differs between CAN and Ethernet.  The
dissector fully decodes each sub-command, including its positive response,
and labels the transport variant in the output string.

Supported sub-commands
~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 12 25 15 48

   * - Sub-code
     - Mnemonic
     - Transport
     - Description
   * - ``0xFF``
     - GET_SLAVE_ID
     - CAN
     - Discover CAN slaves via echo / inverse echo.
   * - ``0xFE``
     - GET_DAQ_ID
     - CAN
     - Retrieve the CAN identifier of a DAQ list.
   * - ``0xFD``
     - SET_DAQ_ID
     - CAN
     - Assign a CAN identifier to a DAQ list.
   * - ``0xFF``
     - GET_SLAVE_ID
     - Ethernet
     - Multicast slave discovery (239.255.0.0:5556).
   * - ``0xFD``
     - GET_SLAVE_ID_EXTENDED
     - Ethernet
     - Extended slave detection with MAC and identification types.
   * - ``0xFC``
     - SET_SLAVE_IP_ADDRESS
     - Ethernet
     - Assign an IPv4 address to an Ethernet slave.

Code example
~~~~~~~~~~~~

.. code-block:: cpp

   #include "xcpdissect.hpp"
   #include <iostream>

   int main() {
       xcp::Dissector d;

       // --- CAN GET_SLAVE_ID command (mode=0, identify by echo) ---
       // Byte 0: 0xF2 (TRANSPORT_LAYER_CMD)
       // Byte 1: 0xFF (GET_SLAVE_ID sub-command)
       // Bytes 2-4: ASCII "XCP" (0x58, 0x43, 0x50)
       // Byte 5: 0x00 (mode = identify by echo)
       uint8_t can_get_slave[] = {0xF2, 0xFF, 0x58, 0x43, 0x50, 0x00};
       std::cout << d.dissect({can_get_slave, 6}, xcp::Direction::COMMAND)
                 << "\n";
       // Output: TRANSPORT_LAYER_CMD(GET_SLAVE_ID, mode = ECHO)

       // --- CAN GET_SLAVE_ID positive response (echo pattern) ---
       // Byte 0: 0xFF (positive response)
       // Bytes 1-3: "XCP" echo (0x58, 0x43, 0x50)
       // Bytes 4-7: canIdCmdStim = 0x00000201
       uint8_t can_slave_resp[] = {0xFF, 0x58, 0x43, 0x50,
                                   0x01, 0x02, 0x00, 0x00};
       std::cout << d.dissect({can_slave_resp, 8}, xcp::Direction::RESPONSE)
                 << "\n";
       // Output: OK(GET_SLAVE_ID, echo = "XCP", canIdCmdStim = 0x00000201)

       // --- CAN GET_DAQ_ID command ---
       // Byte 0: 0xF2 (TRANSPORT_LAYER_CMD)
       // Byte 1: 0xFE (GET_DAQ_ID sub-command)
       // Bytes 2-3: daqListNumber = 3 (little-endian)
       xcp::Dissector d2;
       uint8_t can_get_daq[] = {0xF2, 0xFE, 0x03, 0x00};
       std::cout << d2.dissect({can_get_daq, 4}, xcp::Direction::COMMAND)
                 << "\n";
       // Output: TRANSPORT_LAYER_CMD(GET_DAQ_ID, daqListNumber = 3)

       // --- ETH GET_SLAVE_ID command (multicast discovery) ---
       // Byte 0: 0xF2 (TRANSPORT_LAYER_CMD)
       // Byte 1: 0xFF (GET_SLAVE_ID sub-command)
       // Bytes 2-3: port = 5556 (little-endian: 0xB4, 0x15)
       // Bytes 4-7: multicast addr 239.255.0.0
       // Bytes 8-19: padding / reserved
       // Byte 20: ipVersion = 0 (IPv4)
       xcp::Dissector d3;
       uint8_t eth_get_slave[21] = {};
       eth_get_slave[0]  = 0xF2;
       eth_get_slave[1]  = 0xFF;
       eth_get_slave[2]  = 0xB4;  // port low byte
       eth_get_slave[3]  = 0x15;  // port high byte
       eth_get_slave[4]  = 239;   // multicast octet 1
       eth_get_slave[5]  = 255;   // multicast octet 2
       eth_get_slave[6]  = 0;     // multicast octet 3
       eth_get_slave[7]  = 0;     // multicast octet 4
       eth_get_slave[20] = 0x00;  // IPv4
       std::cout << d3.dissect({eth_get_slave, 21}, xcp::Direction::COMMAND)
                 << "\n";
       // Output: TRANSPORT_LAYER_CMD(GET_SLAVE_ID [ETH],
       //         addr = 239.255.0.0:5556, ipVersion = IPv4)

       return 0;
   }

CAN / Ethernet disambiguation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Sub-codes ``0xFF`` and ``0xFD`` are shared between CAN and Ethernet with
different wire formats.  Because the XCP specification does not include an
explicit transport tag inside the ``TRANSPORT_LAYER_CMD`` payload, the
library applies the following heuristic at dissection time:

1. **GET_SLAVE_ID (``0xFF``)** — if the payload is ≤ 8 bytes, or bytes 2–4
   match the ASCII pattern ``XCP`` (``0x58 0x43 0x50``), the frame is
   decoded as CAN.  Otherwise (payload ≥ 21 bytes) it is decoded as
   Ethernet multicast discovery.

2. **``0xFD``** — if the payload is ≥ 21 bytes the frame is decoded as the
   Ethernet GET_SLAVE_ID_EXTENDED sub-command.  Shorter payloads (≥ 8
   bytes) are decoded as the CAN SET_DAQ_ID sub-command.

.. note::

   The heuristic is deterministic for well-formed frames.  Callers that
   know the transport a priori do not need to take any special action — the
   dissector infers it automatically.

New error codes
~~~~~~~~~~~~~~~

Two error codes have been added to the dissector's error-response table:

.. list-table::
   :header-rows: 1
   :widths: 15 30 55

   * - Code
     - Mnemonic
     - Meaning
   * - ``0x34``
     - ERR_SUBCMD_UNKNOWN
     - The sub-command code inside a ``TRANSPORT_LAYER_CMD`` or
       ``USER_CMD`` is not recognised by the slave.
   * - ``0x35``
     - ERR_TIMECORR_STATE_CHANGE
     - A time-correlation state transition was rejected by the slave
       (XCP 1.5 time synchronisation).
