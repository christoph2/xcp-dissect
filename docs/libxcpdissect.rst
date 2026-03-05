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
