xcpdump / xcp-dissect
=====================

*Transport-agnostic XCP/ASAM MC-1 dissector — C++ library, Python (Scapy) bindings, and a Wireshark Lua plugin.*

**xcpdump / xcp-dissect** is a suite of tools for capturing, dissecting, and analysing
`ASAM MCD-1 XCP <https://www.asam.net/standards/detail/mcd-1-xcp/>`_ (Calibration Protocol)
frames across every common transport layer: CAN/CAN FD, Ethernet (UDP/TCP), and USB.

Whether you need a candump-like command-line sniffer for a live SocketCAN bus, a reusable C++17
library to embed dissection in your own toolchain, Scapy packet classes for scripted test automation,
or a full Wireshark GUI dissector, this project has you covered.

.. toctree::
   :maxdepth: 2
   :caption: Contents

   overview
   xcpdump
   libxcpdissect
   python
   scapy
   wireshark
   changelog

Indices and tables
------------------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
