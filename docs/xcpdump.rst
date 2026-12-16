xcpdump — CLI Sniffer
=====================

**xcpdump** is a candump-like command-line sniffer for ASAM MCD-1 XCP frames on CAN buses.
It reads raw SocketCAN frames in real time, extracts the XCP payload, dissects every
command and response, and prints an annotated, human-readable trace to the terminal.

.. image:: xcpdump_screenshot01.png
   :alt: xcpdump terminal output showing annotated XCP frames

.. warning::

   **xcpdump runs on Linux/SocketCAN only.**  It requires a Linux kernel with
   SocketCAN support and the ``can`` / ``can_raw`` kernel modules loaded.

Prerequisites
-------------

* Linux with SocketCAN support (kernel ≥ 3.6)
* A CAN interface visible in ``ip link`` (e.g. ``can0``, ``vcan0``)
* A C++17 compiler and CMake 3.16 or later
* Optional: ``linux-headers`` package matching your running kernel

On Debian/Ubuntu::

    sudo apt-get install linux-headers-$(uname -r)

Building
--------

From the repository root:

.. code-block:: bash

   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build
   sudo cmake --install build --prefix /usr/local

This installs ``xcpdump`` to ``/usr/local/bin``.

Usage
-----

.. code-block:: text

   Usage: xcpdump [options] <CAN interface>

   Options:
     -m <can_id>   XCP master CAN ID  (use 8 hex digits for extended IDs)
     -s <can_id>   XCP slave  CAN ID  (use 8 hex digits for extended IDs)
     -d            Include DTO (Data Transfer Object) frames in the output
     -c            Enable colour mode
     -t <type>     Timestamp format:
                     a — absolute
                     d — delta
                     z — zero-based
                     A — absolute with date

   CAN IDs are given as hexadecimal values (no ``0x`` prefix required).

Options reference
-----------------

``-m`` / ``-s`` — Master and slave CAN IDs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

XCP uses a dedicated CAN ID for master-to-slave (command) frames and a separate ID
for slave-to-master (response/DAQ) frames.  Provide both to enable correct
``COMMAND`` / ``RESPONSE`` direction annotation::

    xcpdump -m 7E0 -s 7E1 can0

Both IDs are required. The implementation currently classifies frames matching
``-s`` as commands and frames matching ``-m`` as responses, opposite to the
option descriptions; account for this when interpreting decoded output.

``-d`` — Include DTOs
~~~~~~~~~~~~~~~~~~~~~

By default, response DTO dissection is suppressed; the frame line is still
printed. Pass ``-d`` to include the DTO description::

    xcpdump -d -m 7E0 -s 7E1 can0

``-c`` — Colour mode
~~~~~~~~~~~~~~~~~~~~~

Enables ANSI colour codes based on the configured CAN IDs. Requires a terminal
that supports ANSI escape sequences.

``-t`` — Timestamp
~~~~~~~~~~~~~~~~~~~

Controls the timestamp prefix on every output line.  Use ``-t a`` for wall-clock time,
``-t d`` to show the interval since the previous frame, ``-t z`` to count from the first
frame, or ``-t A`` to include the full date.

Example session
---------------

.. code-block:: text

   $ xcpdump -c -t a -m 7E1 -s 7E0 can0
    (1620000000.123456)  can0  7E0  [02]  -> CONNECT(mode = NORMAL)
    (1620000000.124101)  can0  7E1  [08]  <- OK(resources = { CAL_PAG DAQ }, commModeBasic = { INTEL BYTE }, maxCto=8, maxDto=8, protocolLayerVersion=1, transportLayerVersion=0)
    (1620000000.125000)  can0  7E0  [01]  -> GET_STATUS()
    (1620000000.125432)  can0  7E1  [06]  <- OK(sessionStatus = { }, protected = { }, sessionConfigurationId = 0)
    (1620000000.126000)  can0  7E0  [02]  -> GET_ID(type = ASCII_TEXT)
    (1620000000.126500)  can0  7E1  [08]  <- OK(mode=0, length=5)
    (1620000000.127000)  can0  7E0  [02]  -> UPLOAD(numElements = 5)
    (1620000000.127600)  can0  7E1  [06]  <- OK(id = "MyECU")

The IDs are swapped in this example to match the current direction
classification described above.

.. tip::

   Use a virtual CAN interface for testing without real hardware::

       sudo modprobe vcan
       sudo ip link add dev vcan0 type vcan
       sudo ip link set up vcan0
       xcpdump -m 7E0 -s 7E1 vcan0

CAN transport-layer sub-commands
---------------------------------

When a slave uses ``TRANSPORT_LAYER_CMD`` sub-commands on CAN (``GET_SLAVE_ID``,
``GET_DAQ_ID``, ``SET_DAQ_ID``), xcpdump dissects them with full field annotation.

``GET_SLAVE_ID`` can use a network-specific broadcast CAN identifier. The
SocketCAN filter only receives frames matching the two configured IDs, so a
broadcast ID must be one of those IDs to appear in the output.
