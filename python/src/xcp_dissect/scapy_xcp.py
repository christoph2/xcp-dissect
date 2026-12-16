"""
scapy_xcp.py — Scapy protocol layers for XCP (ASAM MC-1 Calibration Protocol) over Ethernet.

XCP/ETH transport header format (4 bytes, little-endian per ASAM spec):
  [LEN:2LE][CTR:2LE]  — followed by XCP packet payload

XCP packet ID byte (first byte of XCP payload) semantics:
  0xC0–0xFF : Commands (master→slave CTO)
               NOTE: 0xFF/0xFE/0xFD/0xFC are shared with response codes;
               direction determines meaning (auto-dispatch favours responses).
  0xFF       : Positive response (slave→master)
  0xFE       : Negative response / error (slave→master)
  0xFD       : Asynchronous event packet (slave→master)
  0xFC       : Service request (slave→master)
  0x00–0xBF  : Data Transfer Objects / DAQ data

Default XCP/ETH UDP ports: 5555 (unicast), 5556 / 5557 (multicast).

All multi-byte fields are little-endian as required by the XCP/ETH spec.

Reference: ASAM MCD-1 XCP, Part 2 (Protocol Layer) and Part 3 (Transport Layer XCP on ETH).
See also lib/xcpdissect.cpp in this project for the full C++ dissector implementation.
"""

try:
    import struct
    from scapy.packet import Packet, bind_layers
    from scapy.fields import (
        ByteField, LEShortField, LEIntField,
        ByteEnumField,
        XByteField, XShortField, XIntField,
        FlagsField, ConditionalField,
        StrField,
        XLEShortField, XLEIntField,
    )
    from scapy.layers.inet import UDP
    from scapy.config import conf
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False


if _SCAPY_AVAILABLE:

    # -------------------------------------------------------------------------
    # Protocol constants
    # -------------------------------------------------------------------------

    #: XCP error codes used in negative response packets.
    XCP_ERROR_CODES = {
        0x00: "CMD_SYNCH",
        0x10: "CMD_BUSY",
        0x11: "DAQ_ACTIVE",
        0x12: "PGM_ACTIVE",
        0x20: "CMD_UNKNOWN",
        0x21: "CMD_SYNTAX",
        0x22: "OUT_OF_RANGE",
        0x23: "WRITE_PROTECTED",
        0x24: "ACCESS_DENIED",
        0x25: "ACCESS_LOCKED",
        0x26: "PAGE_NOT_VALID",
        0x27: "MODE_NOT_VALID",
        0x28: "SEGMENT_NOT_VALID",
        0x29: "SEQUENCE",
        0x2A: "DAQ_CONFIG",
        0x30: "MEMORY_OVERFLOW",
        0x31: "GENERIC",
        0x32: "VERIFY",
        0x33: "RESOURCE_TEMP_NOT_ACCESSIBLE",
        0x34: "SUBCOMMAND_UNKNOWN",
        0x35: "TIMECORR_STATE_CHANGE",
    }

    #: Event codes used in asynchronous event packets (slave→master).
    XCP_EVENT_CODES = {
        0x00: "EV_RESUME_MODE",
        0x01: "EV_CLEAR_DAQ",
        0x02: "EV_STORE_DAQ",
        0x03: "EV_STORE_CAL",
        0x05: "EV_CMD_PENDING",
        0x06: "EV_DAQ_OVERLOAD",
        0x07: "EV_SESSION_TERMINATED",
        0x08: "EV_TIME_SYNC",
        0x09: "EV_STIM_TIMEOUT",
        0x0A: "EV_SLEEP",
        0x0B: "EV_WAKE_UP",
        0x0C: "EV_USER",
        0x0D: "EV_TRANSPORT",
        0xFE: "EV_ECU_STATE_CHANGE",
        0xFF: "EV_USER_DEFINED",
    }

    # =========================================================================
    # XCP/ETH Transport Header
    # =========================================================================

    class XCPTransport(Packet):
        """XCP/ETH transport header — 4 bytes, little-endian per ASAM spec.

        ``len`` is the byte count of the immediately following XCP packet and
        is auto-computed by ``post_build`` when left as ``None``.
        ``ctr`` is a free-running counter for duplicate/loss detection.
        """

        name = "XCP Transport"
        fields_desc = [
            LEShortField("len", None),   # payload byte count — None → auto-fill
            LEShortField("ctr", 0),      # packet counter (wraps at 65535)
        ]

        def post_build(self, pkt, pay):
            """Auto-fill ``len`` field with the actual payload length."""
            if self.len is None:
                pkt = struct.pack("<H", len(pay)) + pkt[2:]
            return pkt + pay

        def guess_payload_class(self, payload):
            """Dispatch XCP payload to the appropriate Packet subclass.

            Bytes 0xFF/0xFE/0xFD/0xFC are interpreted as slave→master
            responses/events by default.  Commands sharing those opcodes
            (CONNECT, DISCONNECT, GET_STATUS, SYNCH) must be instantiated
            explicitly when crafting master→slave traffic.
            """
            if not payload:
                return conf.raw_layer
            code = payload[0]
            if code == 0xFF:
                return XCPPositiveResponse
            elif code == 0xFE:
                return XCPNegativeResponse
            elif code == 0xFD:
                return XCPEvent
            elif code == 0xFC:
                return XCPServiceRequest
            elif code in _COMMAND_MAP:
                return _COMMAND_MAP[code]
            elif 0xC0 <= code <= 0xFF:
                return XCPCommand        # unknown command opcode
            else:
                return conf.raw_layer   # DTO / DAQ data

    # =========================================================================
    # Slave → Master response / event packets
    # =========================================================================

    class XCPPositiveResponse(Packet):
        """Positive response (0xFF) from XCP slave.

        The ``data`` field carries response-specific bytes whose structure
        depends on the preceding command (see ``XCPConnectResponse``,
        ``XCPGetStatusResponse`` for parsed forms).
        """
        name = "XCP Positive Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            StrField("data", b""),
        ]

    class XCPNegativeResponse(Packet):
        """Negative response / error packet (0xFE) from XCP slave."""
        name = "XCP Negative Response"
        fields_desc = [
            XByteField("packet_id", 0xFE),
            ByteEnumField("error_code", 0x20, XCP_ERROR_CODES),
        ]

    class XCPEvent(Packet):
        """Asynchronous event packet (0xFD) from XCP slave."""
        name = "XCP Event"
        fields_desc = [
            XByteField("packet_id", 0xFD),
            ByteEnumField("event_code", 0x00, XCP_EVENT_CODES),
            StrField("event_info", b""),
        ]

    class XCPServiceRequest(Packet):
        """Service request (0xFC) from XCP slave — e.g. text output."""
        name = "XCP Service Request"
        fields_desc = [
            XByteField("packet_id", 0xFC),
            ByteEnumField("service_code", 0x02, {
                0x01: "RESET",
                0x02: "TEXT",
                0x03: "CLEAR_TEXT",
            }),
            StrField("text", b""),
        ]

    # -------------------------------------------------------------------------
    # Specific parsed response classes for the most common commands
    # -------------------------------------------------------------------------

    class XCPConnectResponse(Packet):
        """Parsed positive response to a CONNECT command.

        ``comm_mode_basic`` bit layout (byte):
          bit 0   : byte order (0=INTEL, 1=MOTOROLA)
          bits 1-2: address granularity (0=BYTE, 1=WORD, 2=DWORD)
          bit 6   : slave block mode supported
          bit 7   : optional comm-mode available
        """
        name = "XCP Connect Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            # Resources bitmap: CAL_PAG=b0, DAQ=b2, STIM=b3, PGM=b4, DBG=b5
            FlagsField("resources", 0, 8,
                       ["CAL_PAG", "_b1", "DAQ", "STIM", "PGM", "DBG", "_b6", "_b7"]),
            XByteField("comm_mode_basic", 0),
            ByteField("max_cto", 8),
            LEShortField("max_dto", 8),
            ByteField("protocol_layer_version", 1),
            ByteField("transport_layer_version", 1),
        ]

    class XCPGetStatusResponse(Packet):
        """Parsed positive response to a GET_STATUS command.

        ``session_status`` bit layout:
          bit 0: storeCalReq, bit 1: calPagCfgLost, bit 2: storeDaqReq,
          bit 3: clearDaqReq, bit 4: daqCfgLost,    bit 6: daqRunning,
          bit 7: resume
        """
        name = "XCP Get Status Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            XByteField("session_status", 0),
            # Protected resources bitmap (same bit positions as resources above)
            FlagsField("resource_protection", 0, 8,
                       ["CAL_PAG", "_b1", "DAQ", "STIM", "PGM", "DBG", "_b6", "_b7"]),
            ByteField("reserved", 0),
            LEShortField("session_configuration_id", 0),
        ]

    # =========================================================================
    # Generic command base (fallback for unrecognised opcodes)
    # =========================================================================

    class XCPCommand(Packet):
        """Generic XCP command — fallback when no specific class matches the opcode."""
        name = "XCP Command"
        fields_desc = [
            XByteField("cmd", 0xC0),
            StrField("data", b""),
        ]

    # =========================================================================
    # Master → Slave command packets — one Packet class per XCP opcode
    # Opcodes follow ASAM MCD-1 XCP Part 2 (Protocol Layer).
    # =========================================================================

    # --- Standard commands (0xFF–0xF0) ---

    class XCPConnect(Packet):
        """CONNECT command (opcode 0xFF) — initiates an XCP session.

        ``mode`` values: 0=NORMAL (standard session), 1=USER_DEFINED (slave-specific).
        """
        name = "XCP Connect"
        fields_desc = [
            XByteField("cmd", 0xFF),
            ByteEnumField("mode", 0, {0: "NORMAL", 1: "USER_DEFINED"}),
        ]

    class XCPDisconnect(Packet):
        """DISCONNECT command (opcode 0xFE) — terminates the XCP session."""
        name = "XCP Disconnect"
        fields_desc = [
            XByteField("cmd", 0xFE),
        ]

    class XCPGetStatus(Packet):
        """GET_STATUS command (opcode 0xFD) — retrieves session and resource status."""
        name = "XCP Get Status"
        fields_desc = [
            XByteField("cmd", 0xFD),
        ]

    class XCPSynch(Packet):
        """SYNCH command (opcode 0xFC) — re-synchronises master and slave after error."""
        name = "XCP Synch"
        fields_desc = [
            XByteField("cmd", 0xFC),
        ]

    class XCPGetCommModeInfo(Packet):
        """GET_COMM_MODE_INFO command (opcode 0xFB) — optional communication parameters."""
        name = "XCP Get Comm Mode Info"
        fields_desc = [
            XByteField("cmd", 0xFB),
        ]

    class XCPGetId(Packet):
        """GET_ID command (opcode 0xFA) — request an identification string from slave.

        ``request_type`` selects which identifier the slave shall return:
          0=ASCII_TEXT, 1=A2L_FILENAME, 2=A2L_FILENAME_AND_PATH,
          3=URL, 4=A2L_FILE_TO_UPLOAD, 5=EPK, 6=ECU, 7=SYSID,
          0xDB=VECTOR_MAPNAMES, 0xDC=VECTOR_MDI, 128-255=USER_DEFINED.
        """
        name = "XCP Get ID"
        fields_desc = [
            XByteField("cmd", 0xFA),
            ByteEnumField("request_type", 0, {
                0x00: "ASCII_TEXT",
                0x01: "A2L_FILENAME",
                0x02: "A2L_FILENAME_AND_PATH",
                0x03: "URL",
                0x04: "A2L_FILE_TO_UPLOAD",
                0x05: "EPK",
                0x06: "ECU",
                0x07: "SYSID",
                0xDB: "VECTOR_MAPNAMES",
                0xDC: "VECTOR_MDI",
            }),
        ]

    class XCPSetRequest(Packet):
        """SET_REQUEST command (opcode 0xF9) — request data store / reload.

        ``mode`` bit flags:
          b0: STORE_CAL_REQ, b1: STORE_DAQ_REQ_NO_RESUME,
          b2: STORE_DAQ_REQ_RESUME, b3: CLEAR_DAQ_REQ.
        """
        name = "XCP Set Request"
        fields_desc = [
            XByteField("cmd", 0xF9),
            FlagsField("mode", 0, 8,
                       ["STORE_CAL_REQ", "STORE_DAQ_REQ_NO_RESUME",
                        "STORE_DAQ_REQ_RESUME", "CLEAR_DAQ_REQ",
                        "_b4", "_b5", "_b6", "_b7"]),
            LEShortField("session_configuration_id", 0),
        ]

    class XCPGetSeed(Packet):
        """GET_SEED command (opcode 0xF8) — retrieves seed for resource unlock."""
        name = "XCP Get Seed"
        fields_desc = [
            XByteField("cmd", 0xF8),
            ByteEnumField("mode", 0, {0: "FIRST_PART", 1: "REMAINING_PART"}),
            ByteField("resource", 0),
        ]

    class XCPUnlock(Packet):
        """UNLOCK command (opcode 0xF7) — sends computed key to unlock a resource."""
        name = "XCP Unlock"
        fields_desc = [
            XByteField("cmd", 0xF7),
            ByteField("length", 0),
            StrField("key", b""),
        ]

    class XCPSetMTA(Packet):
        """SET_MTA command (opcode 0xF6) — sets the Memory Transfer Address.

        Subsequent UPLOAD / DOWNLOAD commands read/write from ``address`` with
        the given ``address_extension``.
        """
        name = "XCP Set MTA"
        fields_desc = [
            XByteField("cmd", 0xF6),
            LEShortField("reserved", 0),
            XByteField("address_extension", 0),
            XLEIntField("address", 0),
        ]

    class XCPUpload(Packet):
        """UPLOAD command (opcode 0xF5) — read ``num_elements`` bytes from MTA."""
        name = "XCP Upload"
        fields_desc = [
            XByteField("cmd", 0xF5),
            ByteField("num_elements", 1),
        ]

    class XCPShortUpload(Packet):
        """SHORT_UPLOAD command (opcode 0xF4) — read bytes from explicit address."""
        name = "XCP Short Upload"
        fields_desc = [
            XByteField("cmd", 0xF4),
            ByteField("num_elements", 1),
            ByteField("reserved", 0),
            XByteField("address_extension", 0),
            XLEIntField("address", 0),
        ]

    class XCPBuildChecksum(Packet):
        """BUILD_CHECKSUM command (opcode 0xF3) — compute checksum over a memory block."""
        name = "XCP Build Checksum"
        fields_desc = [
            XByteField("cmd", 0xF3),
            ByteField("reserved1", 0),
            LEShortField("reserved2", 0),
            LEIntField("block_size", 0),
        ]

    class XCPTransportLayerCmd(Packet):
        """TRANSPORT_LAYER_CMD command (opcode 0xF2) — transport-specific sub-command.

        Sub-command 0xFA is GET_DAQ_CLOCK_MULTICAST (XCP/ETH only).
        For typed variants see: XCPGetSlaveIdCan, XCPGetSlaveIdEth,
        XCPGetDaqId, XCPSetDaqId, XCPGetSlaveIdExtended, XCPSetSlaveIpAddress.
        """
        name = "XCP Transport Layer Cmd"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0x00),
            StrField("data", b""),
        ]

    # -- CAN-only transport layer sub-commands --------------------------------

    class XCPGetSlaveIdCan(Packet):
        """GET_SLAVE_ID (CAN) sub-command (0xF2/0xFF) — discover CAN slaves.

        ``mode`` values: 0 = identify by echo, 1 = confirm by inverse echo.
        """
        name = "XCP Get Slave ID (CAN)"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFF),
            XByteField("x_ascii", 0x58),
            XByteField("c_ascii", 0x43),
            XByteField("p_ascii", 0x50),
            ByteEnumField("mode", 0, {
                0: "identify_by_echo",
                1: "confirm_by_inverse_echo",
            }),
        ]

    class XCPGetSlaveIdCanEchoResponse(Packet):
        """GET_SLAVE_ID (CAN) positive response — identify by echo."""
        name = "XCP Get Slave ID (CAN) Echo Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            XByteField("x_echo", 0x58),
            XByteField("c_echo", 0x43),
            XByteField("p_echo", 0x50),
            LEIntField("can_id_cmd_stim", 0),
        ]

    class XCPGetSlaveIdCanInverseResponse(Packet):
        """GET_SLAVE_ID (CAN) positive response — confirm by inverse echo."""
        name = "XCP Get Slave ID (CAN) Inverse Echo Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            XByteField("inv_x", 0xA7),
            XByteField("inv_c", 0xBC),
            XByteField("inv_p", 0xAF),
            LEIntField("can_id_cmd_stim", 0),
        ]

    class XCPGetDaqId(Packet):
        """GET_DAQ_ID (CAN) sub-command (0xF2/0xFE) — get DAQ list CAN identifier."""
        name = "XCP Get DAQ ID"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFE),
            LEShortField("daq_list_number", 0),
        ]

    class XCPGetDaqIdResponse(Packet):
        """GET_DAQ_ID (CAN) positive response."""
        name = "XCP Get DAQ ID Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            ByteEnumField("can_id_fixed", 0, {
                0: "configurable",
                1: "fixed",
            }),
            LEShortField("reserved", 0),
            LEIntField("can_id", 0),
        ]

    class XCPSetDaqId(Packet):
        """SET_DAQ_ID (CAN) sub-command (0xF2/0xFD) — set DAQ list CAN identifier."""
        name = "XCP Set DAQ ID"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFD),
            LEShortField("daq_list_number", 0),
            LEIntField("can_id", 0),
        ]

    # -- ETH-only transport layer sub-commands --------------------------------

    class XCPGetSlaveIdEth(Packet):
        """GET_SLAVE_ID (ETH) sub-command (0xF2/0xFF) — discover ETH slaves via multicast."""
        name = "XCP Get Slave ID (ETH)"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFF),
            LEShortField("port", 0),
            ByteField("mcast_ip_1", 0),
            ByteField("mcast_ip_2", 0),
            ByteField("mcast_ip_3", 0),
            ByteField("mcast_ip_4", 0),
            StrField("reserved", b"\x00" * 12),
            ByteEnumField("ip_version", 0, {0: "IPv4"}),
        ]

    class XCPGetSlaveIdEthResponse(Packet):
        """GET_SLAVE_ID (ETH) positive response — slave detection on Ethernet."""
        name = "XCP Get Slave ID (ETH) Response"
        fields_desc = [
            ByteField("slave_ip_1", 0),
            ByteField("slave_ip_2", 0),
            ByteField("slave_ip_3", 0),
            ByteField("slave_ip_4", 0),
            StrField("reserved", b"\x00" * 12),
            LEShortField("slave_port", 0),
            XByteField("status", 0),
            XByteField("resource", 0),
            LEIntField("id_length", 0),
            StrField("identification", b""),
        ]

    class XCPGetSlaveIdExtended(Packet):
        """GET_SLAVE_ID_EXTENDED (ETH) sub-command (0xF2/0xFD) — extended slave detection."""
        name = "XCP Get Slave ID Extended (ETH)"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFD),
            LEShortField("port", 0),
            ByteField("mcast_ip_1", 0),
            ByteField("mcast_ip_2", 0),
            ByteField("mcast_ip_3", 0),
            ByteField("mcast_ip_4", 0),
            StrField("reserved", b"\x00" * 12),
            XByteField("mode", 0),
        ]

    class XCPGetSlaveIdExtendedResponse(Packet):
        """GET_SLAVE_ID_EXTENDED (ETH) positive response."""
        name = "XCP Get Slave ID Extended (ETH) Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            XByteField("sub_cmd", 0xFD),
            ByteField("slave_ip_1", 0),
            ByteField("slave_ip_2", 0),
            ByteField("slave_ip_3", 0),
            ByteField("slave_ip_4", 0),
            StrField("reserved", b"\x00" * 12),
            LEShortField("slave_port", 0),
            XByteField("status", 0),
            XByteField("resource", 0),
            LEIntField("id_length", 0),
            StrField("data", b""),
        ]

    class XCPSetSlaveIpAddress(Packet):
        """SET_SLAVE_IP_ADDRESS (ETH) sub-command (0xF2/0xFC) — assign IP to slave."""
        name = "XCP Set Slave IP Address"
        fields_desc = [
            XByteField("cmd", 0xF2),
            XByteField("sub_cmd", 0xFC),
            LEShortField("port", 0),
            ByteField("mcast_ip_1", 0),
            ByteField("mcast_ip_2", 0),
            ByteField("mcast_ip_3", 0),
            ByteField("mcast_ip_4", 0),
            StrField("reserved", b"\x00" * 12),
            XByteField("mode", 0),
            ByteField("mac_1", 0),
            ByteField("mac_2", 0),
            ByteField("mac_3", 0),
            ByteField("mac_4", 0),
            ByteField("mac_5", 0),
            ByteField("mac_6", 0),
            ByteField("assigned_ip_1", 0),
            ByteField("assigned_ip_2", 0),
            ByteField("assigned_ip_3", 0),
            ByteField("assigned_ip_4", 0),
        ]

    class XCPSetSlaveIpAddressResponse(Packet):
        """SET_SLAVE_IP_ADDRESS (ETH) positive response."""
        name = "XCP Set Slave IP Address Response"
        fields_desc = [
            XByteField("packet_id", 0xFF),
            XByteField("sub_cmd", 0xFC),
            ByteEnumField("status", 0, {
                0: "IP_valid",
                1: "activating",
                2: "manual_action_needed",
            }),
            ByteField("mac_1", 0),
            ByteField("mac_2", 0),
            ByteField("mac_3", 0),
            ByteField("mac_4", 0),
            ByteField("mac_5", 0),
            ByteField("mac_6", 0),
        ]

    class XCPSetSlaveIpAddressNegResponse(Packet):
        """SET_SLAVE_IP_ADDRESS (ETH) negative response."""
        name = "XCP Set Slave IP Address Negative Response"
        fields_desc = [
            XByteField("packet_id", 0xFE),
            XByteField("sub_cmd", 0xFC),
            ByteEnumField("error_code", 0x20, XCP_ERROR_CODES),
            ByteField("mac_1", 0),
            ByteField("mac_2", 0),
            ByteField("mac_3", 0),
            ByteField("mac_4", 0),
            ByteField("mac_5", 0),
            ByteField("mac_6", 0),
        ]

    class XCPUserCmd(Packet):
        """USER_CMD command (opcode 0xF1) — user-defined / slave-proprietary command."""
        name = "XCP User Cmd"
        fields_desc = [
            XByteField("cmd", 0xF1),
            ByteField("sub_cmd", 0),
            StrField("parameters", b""),
        ]

    class XCPDownload(Packet):
        """DOWNLOAD command (opcode 0xF0) — write ``num_elements`` bytes to MTA."""
        name = "XCP Download"
        fields_desc = [
            XByteField("cmd", 0xF0),
            ByteField("num_elements", 1),
            StrField("data", b""),
        ]

    class XCPDownloadNext(Packet):
        """DOWNLOAD_NEXT command (opcode 0xEF) — block-mode DOWNLOAD continuation."""
        name = "XCP Download Next"
        fields_desc = [
            XByteField("cmd", 0xEF),
            ByteField("num_elements", 1),
            StrField("data", b""),
        ]

    class XCPDownloadMax(Packet):
        """DOWNLOAD_MAX command (opcode 0xEE) — full-CTO-size download, no count field."""
        name = "XCP Download Max"
        fields_desc = [
            XByteField("cmd", 0xEE),
            StrField("data", b""),
        ]

    class XCPShortDownload(Packet):
        """SHORT_DOWNLOAD command (opcode 0xED) — write bytes to an explicit address."""
        name = "XCP Short Download"
        fields_desc = [
            XByteField("cmd", 0xED),
            ByteField("num_elements", 1),
            ByteField("reserved", 0),
            XByteField("address_extension", 0),
            XLEIntField("address", 0),
            StrField("data", b""),
        ]

    # --- Calibration / Paging commands (0xEC–0xE4) ---

    class XCPModifyBits(Packet):
        """MODIFY_BITS command (opcode 0xEC) — read-modify-write via shift/AND/XOR."""
        name = "XCP Modify Bits"
        fields_desc = [
            XByteField("cmd", 0xEC),
            ByteField("shift_value", 0),
            XLEShortField("and_mask", 0xFFFF),
            XLEShortField("xor_mask", 0x0000),
        ]

    class XCPSetCalPage(Packet):
        """SET_CAL_PAGE command (opcode 0xEB) — select active calibration page.

        ``mode`` bit flags: b0=ECU_access, b1=XCP_access, b7=ALL_segments.
        """
        name = "XCP Set Cal Page"
        fields_desc = [
            XByteField("cmd", 0xEB),
            XByteField("mode", 0),
            ByteField("logical_data_segment_number", 0),
            ByteField("logical_data_page_number", 0),
        ]

    class XCPGetCalPage(Packet):
        """GET_CAL_PAGE command (opcode 0xEA) — query the currently active cal page."""
        name = "XCP Get Cal Page"
        fields_desc = [
            XByteField("cmd", 0xEA),
            XByteField("mode", 0),
            ByteField("logical_data_segment_number", 0),
            ByteField("logical_data_page_number", 0),
        ]

    class XCPGetPagProcessorInfo(Packet):
        """GET_PAG_PROCESSOR_INFO command (opcode 0xE9) — paging capabilities."""
        name = "XCP Get Pag Processor Info"
        fields_desc = [
            XByteField("cmd", 0xE9),
        ]

    class XCPGetSegmentInfo(Packet):
        """GET_SEGMENT_INFO command (opcode 0xE8) — memory segment information.

        ``mode`` values:
          0=GET_BASIC_ADDRESS_INFO, 1=GET_STANDARD_INFO, 2=GET_ADDRESS_MAPPING_INFO.
        ``segment_info`` / ``mapping_index`` meaning depends on ``mode``.
        """
        name = "XCP Get Segment Info"
        fields_desc = [
            XByteField("cmd", 0xE8),
            ByteEnumField("mode", 0, {
                0: "GET_BASIC_ADDRESS_INFO",
                1: "GET_STANDARD_INFO",
                2: "GET_ADDRESS_MAPPING_INFO",
            }),
            ByteField("segment_number", 0),
            ByteField("segment_info", 0),
            ByteField("mapping_index", 0),
        ]

    class XCPGetPageInfo(Packet):
        """GET_PAGE_INFO command (opcode 0xE7) — page access / write properties."""
        name = "XCP Get Page Info"
        fields_desc = [
            XByteField("cmd", 0xE7),
            ByteField("reserved", 0),
            ByteField("segment_number", 0),
            ByteField("page_number", 0),
        ]

    class XCPSetSegmentMode(Packet):
        """SET_SEGMENT_MODE command (opcode 0xE6) — enable/disable FREEZE on segment."""
        name = "XCP Set Segment Mode"
        fields_desc = [
            XByteField("cmd", 0xE6),
            FlagsField("mode", 0, 8,
                       ["FREEZE", "_b1", "_b2", "_b3", "_b4", "_b5", "_b6", "_b7"]),
            ByteField("segment_number", 0),
        ]

    class XCPGetSegmentMode(Packet):
        """GET_SEGMENT_MODE command (opcode 0xE5) — query segment FREEZE mode."""
        name = "XCP Get Segment Mode"
        fields_desc = [
            XByteField("cmd", 0xE5),
            ByteField("reserved", 0),
            ByteField("segment_number", 0),
        ]

    class XCPCopyCalPage(Packet):
        """COPY_CAL_PAGE command (opcode 0xE4) — copy calibration page."""
        name = "XCP Copy Cal Page"
        fields_desc = [
            XByteField("cmd", 0xE4),
            ByteField("src_segment", 0),
            ByteField("src_page", 0),
            ByteField("dst_segment", 0),
            ByteField("dst_page", 0),
        ]

    # --- DAQ / STIM commands (0xE3–0xD6) ---

    class XCPClearDaqList(Packet):
        """CLEAR_DAQ_LIST command (opcode 0xE3) — reset DAQ list configuration."""
        name = "XCP Clear DAQ List"
        fields_desc = [
            XByteField("cmd", 0xE3),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
        ]

    class XCPSetDaqPtr(Packet):
        """SET_DAQ_PTR command (opcode 0xE2) — set DAQ list / ODT write pointer."""
        name = "XCP Set DAQ Ptr"
        fields_desc = [
            XByteField("cmd", 0xE2),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
            ByteField("odt_number", 0),
            ByteField("odt_entry_number", 0),
        ]

    class XCPWriteDaq(Packet):
        """WRITE_DAQ command (opcode 0xE1) — write one element into the current ODT.

        ``bit_offset`` = 0xFF means no bit offset (full element).
        """
        name = "XCP Write DAQ"
        fields_desc = [
            XByteField("cmd", 0xE1),
            ByteField("bit_offset", 0xFF),
            ByteField("size_of_element", 1),
            XByteField("address_extension", 0),
            XLEIntField("address", 0),
        ]

    class XCPSetDaqListMode(Packet):
        """SET_DAQ_LIST_MODE command (opcode 0xE0) — configure a DAQ list.

        ``mode`` bit flags:
          b0=ALTERNATING, b1=DIRECTION (0=DAQ, 1=STIM),
          b4=TIMESTAMP, b5=PID_OFF.
        """
        name = "XCP Set DAQ List Mode"
        fields_desc = [
            XByteField("cmd", 0xE0),
            FlagsField("mode", 0, 8,
                       ["ALTERNATING", "DIRECTION", "_b2", "_b3",
                        "TIMESTAMP", "PID_OFF", "_b6", "_b7"]),
            LEShortField("daq_list_number", 0),
            LEShortField("event_channel_number", 0),
            ByteField("transmission_rate_prescaler", 1),
            ByteField("daq_list_priority", 0),
        ]

    class XCPGetDaqListMode(Packet):
        """GET_DAQ_LIST_MODE command (opcode 0xDF) — query DAQ list configuration."""
        name = "XCP Get DAQ List Mode"
        fields_desc = [
            XByteField("cmd", 0xDF),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
        ]

    class XCPStartStopDaqList(Packet):
        """START_STOP_DAQ_LIST command (opcode 0xDE) — start/stop/select a DAQ list."""
        name = "XCP Start Stop DAQ List"
        fields_desc = [
            XByteField("cmd", 0xDE),
            ByteEnumField("mode", 0, {0: "STOP", 1: "START", 2: "SELECT"}),
            LEShortField("daq_list_number", 0),
        ]

    class XCPStartStopSynch(Packet):
        """START_STOP_SYNCH command (opcode 0xDD) — start/stop all selected DAQ lists."""
        name = "XCP Start Stop Synch"
        fields_desc = [
            XByteField("cmd", 0xDD),
            ByteEnumField("mode", 0, {
                0: "STOP_ALL",
                1: "START_SELECTED",
                2: "STOP_SELECTED",
                3: "PREPARE_START_SELECTED",
            }),
        ]

    class XCPGetDaqClock(Packet):
        """GET_DAQ_CLOCK command (opcode 0xDC) — retrieve slave timestamp."""
        name = "XCP Get DAQ Clock"
        fields_desc = [
            XByteField("cmd", 0xDC),
        ]

    class XCPReadDaq(Packet):
        """READ_DAQ command (opcode 0xDB) — read the element at the current DAQ pointer."""
        name = "XCP Read DAQ"
        fields_desc = [
            XByteField("cmd", 0xDB),
        ]

    class XCPGetDaqProcessorInfo(Packet):
        """GET_DAQ_PROCESSOR_INFO command (opcode 0xDA) — DAQ engine capabilities."""
        name = "XCP Get DAQ Processor Info"
        fields_desc = [
            XByteField("cmd", 0xDA),
        ]

    class XCPGetDaqResolutionInfo(Packet):
        """GET_DAQ_RESOLUTION_INFO command (opcode 0xD9) — DAQ/STIM element sizing."""
        name = "XCP Get DAQ Resolution Info"
        fields_desc = [
            XByteField("cmd", 0xD9),
        ]

    class XCPGetDaqListInfo(Packet):
        """GET_DAQ_LIST_INFO command (opcode 0xD8) — info on a specific DAQ list."""
        name = "XCP Get DAQ List Info"
        fields_desc = [
            XByteField("cmd", 0xD8),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
        ]

    class XCPGetDaqEventInfo(Packet):
        """GET_DAQ_EVENT_INFO command (opcode 0xD7) — info on an event channel."""
        name = "XCP Get DAQ Event Info"
        fields_desc = [
            XByteField("cmd", 0xD7),
            ByteField("reserved", 0),
            LEShortField("event_channel_number", 0),
        ]

    class XCPFreeDaq(Packet):
        """FREE_DAQ command (opcode 0xD6) — release all dynamic DAQ lists."""
        name = "XCP Free DAQ"
        fields_desc = [
            XByteField("cmd", 0xD6),
        ]

    class XCPAllocDaq(Packet):
        """ALLOC_DAQ command (opcode 0xD5) — allocate N dynamic DAQ lists."""
        name = "XCP Alloc DAQ"
        fields_desc = [
            XByteField("cmd", 0xD5),
            ByteField("reserved", 0),
            LEShortField("daq_count", 0),
        ]

    class XCPAllocOdt(Packet):
        """ALLOC_ODT command (opcode 0xD4) — allocate ODTs for a DAQ list."""
        name = "XCP Alloc ODT"
        fields_desc = [
            XByteField("cmd", 0xD4),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
            ByteField("odt_count", 0),
        ]

    class XCPAllocOdtEntry(Packet):
        """ALLOC_ODT_ENTRY command (opcode 0xD3) — allocate entries in a DAQ ODT."""
        name = "XCP Alloc ODT Entry"
        fields_desc = [
            XByteField("cmd", 0xD3),
            ByteField("reserved", 0),
            LEShortField("daq_list_number", 0),
            ByteField("odt_number", 0),
            ByteField("odt_entries_count", 0),
        ]

    # --- Programming commands (0xD2–0xC8) ---

    class XCPProgramStart(Packet):
        """PROGRAM_START command (opcode 0xD2) — switch slave to programming mode."""
        name = "XCP Program Start"
        fields_desc = [
            XByteField("cmd", 0xD2),
        ]

    class XCPProgramClear(Packet):
        """PROGRAM_CLEAR command (opcode 0xD1) — erase memory sector before programming.

        ``access_mode``: 0=ABSOLUTE (clear_range is byte count),
                         1=FUNCTIONAL (clear_range is ignored).
        """
        name = "XCP Program Clear"
        fields_desc = [
            XByteField("cmd", 0xD1),
            ByteEnumField("access_mode", 0, {0: "ABSOLUTE", 1: "FUNCTIONAL"}),
            LEShortField("reserved", 0),
            LEIntField("clear_range", 0),
        ]

    class XCPProgram(Packet):
        """PROGRAM command (opcode 0xD0) — write data to flash memory at MTA."""
        name = "XCP Program"
        fields_desc = [
            XByteField("cmd", 0xD0),
            ByteField("num_elements", 1),
            StrField("data", b""),
        ]

    class XCPProgramReset(Packet):
        """PROGRAM_RESET command (opcode 0xCF) — leave programming mode."""
        name = "XCP Program Reset"
        fields_desc = [
            XByteField("cmd", 0xCF),
        ]

    class XCPGetPgmProcessorInfo(Packet):
        """GET_PGM_PROCESSOR_INFO command (opcode 0xCE) — programming capabilities."""
        name = "XCP Get Pgm Processor Info"
        fields_desc = [
            XByteField("cmd", 0xCE),
        ]

    class XCPGetSectorInfo(Packet):
        """GET_SECTOR_INFO command (opcode 0xCD) — flash sector information.

        ``mode``: 0=GET_START_ADDRESS, 1=GET_LENGTH, 2=GET_NAME_LENGTH.
        """
        name = "XCP Get Sector Info"
        fields_desc = [
            XByteField("cmd", 0xCD),
            ByteEnumField("mode", 0, {
                0: "GET_START_ADDRESS",
                1: "GET_LENGTH",
                2: "GET_NAME_LENGTH",
            }),
            ByteField("sector_number", 0),
        ]

    class XCPProgramPrepare(Packet):
        """PROGRAM_PREPARE command (opcode 0xCC) — prepare slave for code upload."""
        name = "XCP Program Prepare"
        fields_desc = [
            XByteField("cmd", 0xCC),
            ByteField("reserved", 0),
            LEShortField("code_size_ag", 0),
        ]

    class XCPProgramFormat(Packet):
        """PROGRAM_FORMAT command (opcode 0xCB) — set compression/encryption method."""
        name = "XCP Program Format"
        fields_desc = [
            XByteField("cmd", 0xCB),
            ByteField("compression_method", 0),
            ByteField("encryption_method", 0),
            ByteField("programming_method", 0),
            ByteField("access_method", 0),
        ]

    class XCPProgramNext(Packet):
        """PROGRAM_NEXT command (opcode 0xCA) — block-mode PROGRAM continuation."""
        name = "XCP Program Next"
        fields_desc = [
            XByteField("cmd", 0xCA),
            ByteField("num_elements", 1),
            StrField("data", b""),
        ]

    class XCPProgramMax(Packet):
        """PROGRAM_MAX command (opcode 0xC9) — full-CTO-size program, no count field."""
        name = "XCP Program Max"
        fields_desc = [
            XByteField("cmd", 0xC9),
            StrField("data", b""),
        ]

    class XCPProgramVerify(Packet):
        """PROGRAM_VERIFY command (opcode 0xC8) — verify flash programming result."""
        name = "XCP Program Verify"
        fields_desc = [
            XByteField("cmd", 0xC8),
            ByteEnumField("verification_mode", 0, {
                0: "START_INTERNAL_ROUTINE",
                1: "SEND_VERIFICATION_VALUE",
            }),
            LEShortField("verification_type", 0),
            LEIntField("verification_value", 0),
        ]

    # --- Extended DAQ / time-sync commands (0xC7–0xC5) ---

    class XCPWriteDaqMultiple(Packet):
        """WRITE_DAQ_MULTIPLE command (opcode 0xC7) — write multiple ODT elements at once.

        ``elements`` contains ``count`` × 8-byte records, each:
          [bitOffset:1][sizeofElement:1][address:4LE][addressExtension:1][reserved:1]
        """
        name = "XCP Write DAQ Multiple"
        fields_desc = [
            XByteField("cmd", 0xC7),
            ByteField("count", 0),
            StrField("elements", b""),
        ]

    class XCPTimeCorrelationProperties(Packet):
        """TIME_CORRELATION_PROPERTIES command (opcode 0xC6) — configure time sync.

        ``set_properties`` byte layout:
          bits 0-1: responseFmt (0=LEGACY, 1=EXT_RESTRICTED, 2=EXT_ALL, 3=RESERVED)
          bits 2-3: timeSyncBridge
          bit  4  : setClusterId

        ``get_properties_request`` is a bitmask of properties to return in the response.
        """
        name = "XCP Time Correlation Properties"
        fields_desc = [
            XByteField("cmd", 0xC6),
            XByteField("set_properties", 0),
            XByteField("get_properties_request", 0),
            ByteField("reserved", 0),
            LEShortField("cluster_id", 0),
        ]

    class XCPDtoCtrProperties(Packet):
        """DTO_CTR_PROPERTIES command (opcode 0xC5) — configure DTO counter checking.

        ``modifier`` bit flags:
          b0=MODIFY_RELATED_EVENT, b1=MODIFY_DAQ_MODE, b2=MODIFY_STIM_MODE.
        ``mode`` bit flags: b0=DAQ_MODE, b1=STIM_MODE.
        """
        name = "XCP DTO CTR Properties"
        fields_desc = [
            XByteField("cmd", 0xC5),
            FlagsField("modifier", 0, 8,
                       ["MODIFY_RELATED_EVENT", "MODIFY_DAQ_MODE", "MODIFY_STIM_MODE",
                        "_b3", "_b4", "_b5", "_b6", "_b7"]),
            LEShortField("event_channel_number", 0),
            LEShortField("related_event_channel_number", 0),
            XByteField("mode", 0),
        ]

    # =========================================================================
    # Level-1 commands (opcode 0xC0) — sub-dispatched on byte[1]
    # =========================================================================

    class XCPLevel1Cmd(Packet):
        """Generic Level-1 command wrapper (opcode 0xC0).

        Sub-commands defined by ASAM XCP 1.1+:
          0x00 = GET_VERSION
          0x01 = SET_DAQ_PACKED_MODE
          0x02 = GET_DAQ_PACKED_MODE

        Use ``XCPGetVersion``, ``XCPSetDaqPackedMode``, or ``XCPGetDaqPackedMode``
        for fully structured representations.
        """
        name = "XCP Level-1 Command"
        fields_desc = [
            XByteField("cmd", 0xC0),
            ByteEnumField("sub_cmd", 0x00, {
                0x00: "GET_VERSION",
                0x01: "SET_DAQ_PACKED_MODE",
                0x02: "GET_DAQ_PACKED_MODE",
            }),
            StrField("data", b""),
        ]

    class XCPGetVersion(Packet):
        """GET_VERSION sub-command (0xC0/0x00) — query protocol and transport versions."""
        name = "XCP Get Version"
        fields_desc = [
            XByteField("cmd", 0xC0),
            XByteField("sub_cmd", 0x00),
        ]

    class XCPSetDaqPackedMode(Packet):
        """SET_DAQ_PACKED_MODE sub-command (0xC0/0x01).

        ``daq_packed_mode`` values:
          0=NO_PACKING, 1=ELEMENT_GROUPED, 2=EVENT_GROUPED.

        ``dpm_timestamp_mode`` and ``dpm_sample_count`` are only present
        when ``daq_packed_mode`` is 1 or 2 (ELEMENT_GROUPED / EVENT_GROUPED).
        """
        name = "XCP Set DAQ Packed Mode"
        fields_desc = [
            XByteField("cmd", 0xC0),
            XByteField("sub_cmd", 0x01),
            LEShortField("daq_list_number", 0),
            ByteEnumField("daq_packed_mode", 0, {
                0: "NO_PACKING",
                1: "ELEMENT_GROUPED",
                2: "EVENT_GROUPED",
            }),
            ConditionalField(
                XByteField("dpm_timestamp_mode", 0),
                lambda pkt: pkt.daq_packed_mode in (1, 2),
            ),
            ConditionalField(
                LEShortField("dpm_sample_count", 0),
                lambda pkt: pkt.daq_packed_mode in (1, 2),
            ),
        ]

    class XCPGetDaqPackedMode(Packet):
        """GET_DAQ_PACKED_MODE sub-command (0xC0/0x02) — query packed-mode config."""
        name = "XCP Get DAQ Packed Mode"
        fields_desc = [
            XByteField("cmd", 0xC0),
            XByteField("sub_cmd", 0x02),
            LEShortField("daq_list_number", 0),
        ]

    # =========================================================================
    # Opcode → command class dispatch table
    # =========================================================================

    #: Maps XCP command opcode byte → Packet class.
    #: Used by ``XCPTransport.guess_payload_class``.
    #: NOTE: 0xFF/0xFE/0xFD/0xFC are listed for completeness but are *not*
    #: reached via auto-dispatch (responses take precedence for those codes).
    _COMMAND_MAP = {
        0xFF: XCPConnect,
        0xFE: XCPDisconnect,
        0xFD: XCPGetStatus,
        0xFC: XCPSynch,
        0xFB: XCPGetCommModeInfo,
        0xFA: XCPGetId,
        0xF9: XCPSetRequest,
        0xF8: XCPGetSeed,
        0xF7: XCPUnlock,
        0xF6: XCPSetMTA,
        0xF5: XCPUpload,
        0xF4: XCPShortUpload,
        0xF3: XCPBuildChecksum,
        0xF2: XCPTransportLayerCmd,
        0xF1: XCPUserCmd,
        0xF0: XCPDownload,
        0xEF: XCPDownloadNext,
        0xEE: XCPDownloadMax,
        0xED: XCPShortDownload,
        0xEC: XCPModifyBits,
        0xEB: XCPSetCalPage,
        0xEA: XCPGetCalPage,
        0xE9: XCPGetPagProcessorInfo,
        0xE8: XCPGetSegmentInfo,
        0xE7: XCPGetPageInfo,
        0xE6: XCPSetSegmentMode,
        0xE5: XCPGetSegmentMode,
        0xE4: XCPCopyCalPage,
        0xE3: XCPClearDaqList,
        0xE2: XCPSetDaqPtr,
        0xE1: XCPWriteDaq,
        0xE0: XCPSetDaqListMode,
        0xDF: XCPGetDaqListMode,
        0xDE: XCPStartStopDaqList,
        0xDD: XCPStartStopSynch,
        0xDC: XCPGetDaqClock,
        0xDB: XCPReadDaq,
        0xDA: XCPGetDaqProcessorInfo,
        0xD9: XCPGetDaqResolutionInfo,
        0xD8: XCPGetDaqListInfo,
        0xD7: XCPGetDaqEventInfo,
        0xD6: XCPFreeDaq,
        0xD5: XCPAllocDaq,
        0xD4: XCPAllocOdt,
        0xD3: XCPAllocOdtEntry,
        0xD2: XCPProgramStart,
        0xD1: XCPProgramClear,
        0xD0: XCPProgram,
        0xCF: XCPProgramReset,
        0xCE: XCPGetPgmProcessorInfo,
        0xCD: XCPGetSectorInfo,
        0xCC: XCPProgramPrepare,
        0xCB: XCPProgramFormat,
        0xCA: XCPProgramNext,
        0xC9: XCPProgramMax,
        0xC8: XCPProgramVerify,
        0xC7: XCPWriteDaqMultiple,
        0xC6: XCPTimeCorrelationProperties,
        0xC5: XCPDtoCtrProperties,
        0xC0: XCPLevel1Cmd,
    }

    # =========================================================================
    # Bind XCPTransport to default XCP/ETH UDP ports
    # =========================================================================

    #: XCP/ETH default port (unicast master↔slave traffic).
    XCP_UDP_PORT = 5555

    bind_layers(UDP, XCPTransport, dport=5555)
    bind_layers(UDP, XCPTransport, sport=5555)
    bind_layers(UDP, XCPTransport, dport=5556)   # multicast
    bind_layers(UDP, XCPTransport, sport=5556)
    bind_layers(UDP, XCPTransport, dport=5557)   # multicast
    bind_layers(UDP, XCPTransport, sport=5557)
