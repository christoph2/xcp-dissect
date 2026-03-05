/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause) */
/*
 * xcp_dissect_bind.cpp — pybind11 bindings for libxcpdissect
 *
 * Exposes xcp::Dissector, xcp::Direction, and xcp::TransportLayer
 * to Python as the _xcp_dissect extension module.
 */

#include <cstring>  /* strdup — required before pybind11.h on some platforms */
#include <pybind11/pybind11.h>

#include "xcpdissect.hpp"

namespace py = pybind11;
using namespace xcp;

PYBIND11_MODULE(_xcp_dissect, m)
{
    m.doc() = R"doc(
        XCP protocol frame dissector — C++ extension.

        Usage::

            from xcp_dissect import Dissector, Direction

            d = Dissector()
            print(d.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
    )doc";

    /* ------------------------------------------------------------------ */
    py::enum_<Direction>(m, "Direction", R"doc(
        Frame direction relative to the master (tool) side.
    )doc")
        .value("COMMAND",  Direction::COMMAND,  "Master → Slave  (CMD / STIM)")
        .value("RESPONSE", Direction::RESPONSE, "Slave  → Master (RES / ERR / EV / SERV / DTO)")
        .export_values();

    /* ------------------------------------------------------------------ */
    py::enum_<TransportLayer>(m, "TransportLayer", R"doc(
        XCP transport layer variant.
    )doc")
        .value("CAN", TransportLayer::CAN, "XCP on CAN / CAN FD  (ISO 17987-1)")
        .value("USB", TransportLayer::USB, "XCP on USB           (ASAM XCP Part 5)")
        .value("ETH", TransportLayer::ETH, "XCP on Ethernet/UDP  (ASAM XCP Part 4)")
        .export_values();

    /* ------------------------------------------------------------------ */
    py::class_<Dissector>(m, "Dissector", R"doc(
        Stateful XCP frame dissector.

        A single ``Dissector`` instance should be used for the lifetime of one
        XCP session so that request/response correlation (tracking the last
        issued service request opcode) works correctly.

        Example::

            d = Dissector()
            # master sends CONNECT
            print(d.dissect(bytes([0xFF, 0x00]), Direction.COMMAND))
            # slave replies
            print(d.dissect(bytes([0xFF, ...]), Direction.RESPONSE))
    )doc")
        .def(py::init<>())
        .def(
            "dissect",
            [](Dissector& self, py::buffer data, Direction dir, bool include_dtos) {
                py::buffer_info info = data.request();
                ByteView view{
                    static_cast<const uint8_t*>(info.ptr),
                    static_cast<std::size_t>(info.size * info.itemsize)
                };
                return self.dissect(view, dir, include_dtos);
            },
            py::arg("data"),
            py::arg("direction"),
            py::arg("include_dtos") = false,
            R"doc(
                Dissect one XCP frame payload.

                :param data:         Raw XCP bytes (``bytes``, ``bytearray``, or any
                                     buffer-protocol object). Transport-layer headers
                                     must be stripped by the caller.
                :param direction:    ``Direction.COMMAND`` or ``Direction.RESPONSE``.
                :param include_dtos: When ``True``, DTO frames in responses are
                                     included in the output. Default: ``False``.
                :returns:            Human-readable dissection string (no trailing
                                     newline), or an empty string for suppressed DTOs.
            )doc"
        );
}
