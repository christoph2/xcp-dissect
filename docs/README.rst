xcpdump / xcp-dissect — Documentation
======================================

The full documentation has been restructured as a Sphinx project.

To build the HTML docs::

    cd docs
    pip install -r requirements.txt
    sphinx-build -b html . _build/html

Then open ``docs/_build/html/index.html`` in a browser.

Documentation sections
-----------------------

* ``index.rst``         — Main entry point and table of contents
* ``overview.rst``      — Architecture overview and layer diagram
* ``xcpdump.rst``       — xcpdump CLI sniffer (Linux/SocketCAN)
* ``libxcpdissect.rst`` — C++17 dissection library API
* ``python.rst``        — Python bindings (xcp-dissect)
* ``scapy.rst``         — Scapy XCP packet layer
* ``wireshark.rst``     — Wireshark Lua dissector
* ``changelog.rst``     — Version history

.. image:: xcpdump_screenshot01.png
   :alt: xcpdump terminal output

