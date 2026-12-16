-- SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
-- ---------------------------------------------------------------------------
-- xcp.lua  —  Wireshark Lua dissector for ASAM MC-1 XCP protocol
--
-- Supports:
--   • XCP on CAN / CAN FD  (ISO 17987-1)  — heuristic + configurable IDs
--   • XCP on Ethernet/UDP  (ASAM XCP Part 4, default port 17725)
--   • XCP on USB is transport-transparent once the payload is extracted
--
-- Installation:
--   Copy this file to Wireshark's personal Lua plugins directory:
--     Linux/macOS : ~/.config/wireshark/plugins/
--     Windows     : %APPDATA%\Wireshark\plugins\
--   Then restart Wireshark or reload Lua plugins (Ctrl+Shift+L).
--
-- Copyright (c) 2026 Christoph Schueler
-- ---------------------------------------------------------------------------

-- ── Guard: require Wireshark ≥ 3.0 ──────────────────────────────────────────
if not wtap then
    error("This script requires Wireshark, not tshark standalone.")
end

-- ── Protocol object ──────────────────────────────────────────────────────────
local xcp_proto = Proto("xcpmc1", "XCP (ASAM MC-1 Calibration Protocol)")

-- ── Preferences ──────────────────────────────────────────────────────────────
xcp_proto.prefs.master_id = Pref.uint(
    "Master CAN-ID", 0x7E0,
    "CAN-ID used by the XCP master (tool). Extended IDs use full 29-bit value."
)
xcp_proto.prefs.slave_id = Pref.uint(
    "Slave CAN-ID", 0x7E1,
    "CAN-ID used by the XCP slave (ECU). Extended IDs use full 29-bit value."
)
xcp_proto.prefs.udp_port = Pref.uint(
    "UDP port", 5555,
    "UDP port for XCP on Ethernet (default 5555)."
)
xcp_proto.prefs.tcp_port = Pref.uint(
    "TCP port", 5555,
    "TCP port for XCP on Ethernet (default 5555)."
)
xcp_proto.prefs.eth_header = Pref.bool(
    "XCP/ETH transport header", true,
    "Strip the 4-byte XCP/ETH transport header (LEN[2] + CTR[2]) before dissecting."
)
xcp_proto.prefs.multicast_port = Pref.uint(
    "Multicast port", 5557,
    "UDP port for GET_DAQ_CLOCK_MULTICAST responses (XCP on ETH, default 5557)."
)

-- ── Lookup tables ─────────────────────────────────────────────────────────────
local CMD_NAMES = {
    [0xFF] = "CONNECT",                [0xFE] = "DISCONNECT",
    [0xFD] = "GET_STATUS",             [0xFC] = "SYNCH",
    [0xFB] = "GET_COMM_MODE_INFO",     [0xFA] = "GET_ID",
    [0xF9] = "SET_REQUEST",            [0xF8] = "GET_SEED",
    [0xF7] = "UNLOCK",                 [0xF6] = "SET_MTA",
    [0xF5] = "UPLOAD",                 [0xF4] = "SHORT_UPLOAD",
    [0xF3] = "BUILD_CHECKSUM",         [0xF2] = "TRANSPORT_LAYER_CMD",
    [0xF1] = "USER_CMD",               [0xF0] = "DOWNLOAD",
    [0xEF] = "DOWNLOAD_NEXT",          [0xEE] = "DOWNLOAD_MAX",
    [0xED] = "SHORT_DOWNLOAD",         [0xEC] = "MODIFY_BITS",
    [0xEB] = "SET_CAL_PAGE",           [0xEA] = "GET_CAL_PAGE",
    [0xE9] = "GET_PAG_PROCESSOR_INFO", [0xE8] = "GET_SEGMENT_INFO",
    [0xE7] = "GET_PAGE_INFO",          [0xE6] = "SET_SEGMENT_MODE",
    [0xE5] = "GET_SEGMENT_MODE",       [0xE4] = "COPY_CAL_PAGE",
    [0xE3] = "CLEAR_DAQ_LIST",         [0xE2] = "SET_DAQ_PTR",
    [0xE1] = "WRITE_DAQ",              [0xE0] = "SET_DAQ_LIST_MODE",
    [0xDF] = "GET_DAQ_LIST_MODE",      [0xDE] = "START_STOP_DAQ_LIST",
    [0xDD] = "START_STOP_SYNCH",       [0xDC] = "GET_DAQ_CLOCK",
    [0xDB] = "READ_DAQ",               [0xDA] = "GET_DAQ_PROCESSOR_INFO",
    [0xD9] = "GET_DAQ_RESOLUTION_INFO",[0xD8] = "GET_DAQ_LIST_INFO",
    [0xD7] = "GET_DAQ_EVENT_INFO",     [0xD6] = "FREE_DAQ",
    [0xD5] = "ALLOC_DAQ",              [0xD4] = "ALLOC_ODT",
    [0xD3] = "ALLOC_ODT_ENTRY",        [0xD2] = "PROGRAM_START",
    [0xD1] = "PROGRAM_CLEAR",          [0xD0] = "PROGRAM",
    [0xCF] = "PROGRAM_RESET",          [0xCE] = "GET_PGM_PROCESSOR_INFO",
    [0xCD] = "GET_SECTOR_INFO",        [0xCC] = "PROGRAM_PREPARE",
    [0xCB] = "PROGRAM_FORMAT",         [0xCA] = "PROGRAM_NEXT",
    [0xC9] = "PROGRAM_MAX",            [0xC8] = "PROGRAM_VERIFY",
    [0xC7] = "WRITE_DAQ_MULTIPLE",     [0xC6] = "TIME_CORRELATION_PROPERTIES",
    [0xC5] = "DTO_CTR_PROPERTIES",
    [0xC0] = "LEVEL1_CMD",
}

local ERR_NAMES = {
    [0x00] = "ERR_CMD_SYNCH",           [0x10] = "ERR_CMD_BUSY",
    [0x11] = "ERR_DAQ_ACTIVE",          [0x12] = "ERR_PGM_ACTIVE",
    [0x20] = "ERR_CMD_UNKNOWN",         [0x21] = "ERR_CMD_SYNTAX",
    [0x22] = "ERR_OUT_OF_RANGE",        [0x23] = "ERR_WRITE_PROTECTED",
    [0x24] = "ERR_ACCESS_DENIED",       [0x25] = "ERR_ACCESS_LOCKED",
    [0x26] = "ERR_PAGE_NOT_VALID",      [0x27] = "ERR_MODE_NOT_VALID",
    [0x28] = "ERR_SEGMENT_NOT_VALID",   [0x29] = "ERR_SEQUENCE",
    [0x2A] = "ERR_DAQ_CONFIG",          [0x30] = "ERR_MEMORY_OVERFLOW",
    [0x31] = "ERR_GENERIC",             [0x32] = "ERR_VERIFY",
    [0x33] = "ERR_RESOURCE_TEMPORARY_NOT_ACCESSIBLE",
    [0x34] = "ERR_SUBCMD_UNKNOWN",
    [0x35] = "ERR_TIMECORR_STATE_CHANGE",
}

local EV_NAMES = {
    [0x00] = "EV_RESUME_MODE",          [0x01] = "EV_CLEAR_DAQ",
    [0x02] = "EV_STORE_DAQ",            [0x03] = "EV_STORE_CAL",
    [0x05] = "EV_CMD_PENDING",          [0x06] = "EV_DAQ_OVERLOAD",
    [0x07] = "EV_SESSION_TERMINATED",   [0x08] = "EV_TIME_SYNC",
    [0x09] = "EV_STIM_TIMEOUT",         [0x0A] = "EV_SLEEP",
    [0x0B] = "EV_WAKE_UP",             [0x0C] = "EV_ECU_STATE_CHANGE",
    [0xFE] = "EV_USER",
    [0xFF] = "EV_TRANSPORT",
}

local CONNECT_MODE = { [0x00] = "NORMAL", [0x01] = "USER_DEFINED" }

local CHECKSUM_METHODS = {
    [0x01] = "XCP_ADD_11",      [0x02] = "XCP_ADD_12",
    [0x03] = "XCP_ADD_14",      [0x04] = "XCP_ADD_22",
    [0x05] = "XCP_ADD_24",      [0x06] = "XCP_ADD_44",
    [0x07] = "XCP_CRC_16",      [0x08] = "XCP_CRC_16_CITT",
    [0x09] = "XCP_CRC_32",      [0xFF] = "USER_DEFINED",
}

local TIME_UNITS = {
    [0]="1ns",[1]="10ns",[2]="100ns",[3]="1us",[4]="10us",[5]="100us",
    [6]="1ms",[7]="10ms",[8]="100ms",[9]="1s",[10]="1ps",[11]="10ps",[12]="100ps",
}

local TRIGGER_INITIATOR_NAMES = {
    [0]="HW_TRIGGER", [1]="XCP_INDEP_TIME_SYNC", [2]="GET_DAQ_CLOCK_MULTICAST",
    [3]="GET_DAQ_CLOCK_MULTICAST_BRIDGE", [4]="SYNC_STATE_CHANGE",
    [5]="LEAP_SECOND", [6]="ECU_RESET", [7]="RESERVED",
}
local TIME_OF_TS_SAMPLING_NAMES = {
    [0]="CMD_PROCESSOR", [1]="LOW_JITTER_IRQ", [2]="ON_TX", [3]="ON_RX",
}
local RESPONSE_FMT_NAMES = {
    [0]="LEGACY", [1]="EXT_RESTRICTED", [2]="EXT_ALL", [3]="RESERVED",
}

-- ── Protocol fields ───────────────────────────────────────────────────────────
local f = xcp_proto.fields

-- Transport (XCP/ETH header)
f.eth_len  = ProtoField.uint16("xcpmc1.eth.len",  "Packet Length",  base.DEC)
f.eth_ctr  = ProtoField.uint16("xcpmc1.eth.ctr",  "Packet Counter", base.DEC)

-- Direction / frame type
f.pid      = ProtoField.uint8 ("xcpmc1.pid",      "Packet ID",      base.HEX, CMD_NAMES)
f.resp_pid = ProtoField.uint8 ("xcpmc1.resp_pid", "Response Code",  base.HEX,
                                { [0xFF]="POSITIVE_RESPONSE", [0xFE]="ERROR",
                                  [0xFD]="EVENT", [0xFC]="SERVICE_REQUEST" })
f.err_code = ProtoField.uint8 ("xcpmc1.err_code", "Error Code",     base.HEX, ERR_NAMES)
f.ev_code  = ProtoField.uint8 ("xcpmc1.ev_code",  "Event Code",     base.HEX, EV_NAMES)

-- CONNECT
f.con_mode = ProtoField.uint8 ("xcpmc1.connect.mode", "Connection Mode", base.HEX,
                                CONNECT_MODE)
f.res_cal_pag = ProtoField.bool("xcpmc1.resources.cal_pag", "CAL/PAG", 8, nil, 0x01)
f.res_daq     = ProtoField.bool("xcpmc1.resources.daq",     "DAQ",     8, nil, 0x04)
f.res_stim    = ProtoField.bool("xcpmc1.resources.stim",    "STIM",    8, nil, 0x08)
f.res_pgm     = ProtoField.bool("xcpmc1.resources.pgm",     "PGM",     8, nil, 0x10)
f.res_dbg     = ProtoField.bool("xcpmc1.resources.dbg",     "DBG",     8, nil, 0x20)
f.max_cto     = ProtoField.uint8 ("xcpmc1.max_cto",  "MAX_CTO",  base.DEC)
f.max_dto     = ProtoField.uint16("xcpmc1.max_dto",  "MAX_DTO",  base.DEC)
f.proto_ver   = ProtoField.uint8 ("xcpmc1.proto_ver","Protocol Layer Version", base.HEX)
f.trans_ver   = ProtoField.uint8 ("xcpmc1.trans_ver","Transport Layer Version", base.HEX)

-- CommModeBasic
-- ProtoField.bool {true_string, false_string}: bit_set(1)=Motorola, bit_clear(0)=Intel
f.byte_order  = ProtoField.bool("xcpmc1.comm_mode.byte_order", "BYTE_ORDER",      8, {"Motorola","Intel"}, 0x01)
f.slave_block = ProtoField.bool("xcpmc1.comm_mode.slave_block","SLAVE_BLOCK_MODE", 8, nil, 0x40)
f.optional    = ProtoField.bool("xcpmc1.comm_mode.optional",   "OPTIONAL",        8, nil, 0x80)

-- MTA / addresses
f.address     = ProtoField.uint32("xcpmc1.address",          "Address",           base.HEX)
f.addr_ext    = ProtoField.uint8 ("xcpmc1.addr_ext",         "Address Extension", base.HEX)

-- Data elements
f.num_elem    = ProtoField.uint8 ("xcpmc1.num_elements", "Number of Data Elements", base.DEC)
f.data_bytes  = ProtoField.bytes ("xcpmc1.data",         "Data")
f.checksum    = ProtoField.uint32("xcpmc1.checksum",     "Checksum",   base.HEX)
f.chk_method  = ProtoField.uint8 ("xcpmc1.chk_method",  "Checksum Method", base.HEX, CHECKSUM_METHODS)

-- DAQ
f.daq_list_nr = ProtoField.uint16("xcpmc1.daq.list_number",    "DAQ List Number",    base.DEC)
f.odt_number  = ProtoField.uint8 ("xcpmc1.daq.odt_number",     "ODT Number",         base.DEC)
f.odt_entry   = ProtoField.uint8 ("xcpmc1.daq.odt_entry",      "ODT Entry Number",   base.DEC)
f.daq_count   = ProtoField.uint16("xcpmc1.daq.count",          "DAQ Count",          base.DEC)
f.odt_count   = ProtoField.uint8 ("xcpmc1.daq.odt_count",      "ODT Count",          base.DEC)
f.event_ch_nr = ProtoField.uint16("xcpmc1.daq.event_channel",  "Event Channel Number", base.DEC)
f.daq_ts_unit = ProtoField.uint8 ("xcpmc1.daq.ts_unit",        "Timestamp Unit",     base.HEX, TIME_UNITS)
f.first_pid   = ProtoField.uint8 ("xcpmc1.daq.first_pid",      "First PID",          base.DEC)
f.timestamp   = ProtoField.uint32("xcpmc1.timestamp",          "Timestamp",          base.DEC)

-- GET_ID / GET_SEED
local GET_ID_TYPES = {
    [0x00] = "ASCII_TEXT",          [0x01] = "A2L_FILENAME",
    [0x02] = "A2L_FILENAME_AND_PATH",[0x03] = "URL",
    [0x04] = "A2L_FILE_TO_UPLOAD",  [0x05] = "EPK",
    [0x06] = "ECU",                 [0x07] = "SYSID",
    [0xDB] = "VECTOR_MAPNAMES",     [0xDC] = "VECTOR_MDI",
}
local function get_id_type_name(t)
    return GET_ID_TYPES[t] or (t >= 0x80 and t <= 0xFF and "USER_DEFINED") or string.format("RESERVED (0x%02X)", t)
end
f.req_id_type = ProtoField.uint8("xcpmc1.get_id.req_type", "Requested ID Type", base.HEX, GET_ID_TYPES)
f.id_length   = ProtoField.uint32("xcpmc1.get_id.length",    "ID Length",          base.DEC)
f.seed_len    = ProtoField.uint8 ("xcpmc1.seed.length",      "Seed Length",        base.DEC)

-- GET_STATUS response
f.sess_status       = ProtoField.uint8("xcpmc1.status.session", "Session Status",  base.HEX)
f.sess_store_cal    = ProtoField.bool ("xcpmc1.status.store_cal",    "STORE_CAL_REQ",    8, {"SET","RESET"}, 0x01)
f.sess_cal_pag_lost = ProtoField.bool ("xcpmc1.status.cal_pag_lost", "CAL_PAG_CFG_LOST", 8, {"SET","RESET"}, 0x02)
f.sess_store_daq    = ProtoField.bool ("xcpmc1.status.store_daq",    "STORE_DAQ_REQ",    8, {"SET","RESET"}, 0x04)
f.sess_clear_daq    = ProtoField.bool ("xcpmc1.status.clear_daq",    "CLEAR_DAQ_REQ",    8, {"SET","RESET"}, 0x08)
f.sess_daq_cfg_lost = ProtoField.bool ("xcpmc1.status.daq_cfg_lost", "DAQ_CFG_LOST",     8, {"SET","RESET"}, 0x10)
f.sess_daq_running  = ProtoField.bool ("xcpmc1.status.daq_running",  "DAQ_RUNNING",      8, {"SET","RESET"}, 0x40)
f.sess_resume       = ProtoField.bool ("xcpmc1.status.resume",       "RESUME",           8, {"SET","RESET"}, 0x80)
f.prot_status = ProtoField.uint8 ("xcpmc1.status.prot",    "Resource Protection Status", base.HEX)
f.sess_cfg_id = ProtoField.uint16("xcpmc1.status.cfg_id",  "Session Configuration ID", base.DEC)

-- MODIFY_BITS
f.shift_val   = ProtoField.uint8 ("xcpmc1.modify.shift",   "Shift Value", base.DEC)
f.and_mask    = ProtoField.uint16("xcpmc1.modify.and",     "AND Mask",    base.HEX)
f.xor_mask    = ProtoField.uint16("xcpmc1.modify.xor",     "XOR Mask",    base.HEX)

-- PGM
f.pgm_clr_range  = ProtoField.uint32("xcpmc1.pgm.clear_range",   "Clear Range",   base.HEX)
f.pgm_code_size  = ProtoField.uint16("xcpmc1.pgm.code_size",     "Code Size [AG]",base.DEC)
f.pgm_sector_nr  = ProtoField.uint8 ("xcpmc1.pgm.sector_number", "Sector Number", base.DEC)

-- Generic remainder
f.remainder  = ProtoField.bytes("xcpmc1.remainder", "Remaining bytes")

-- DAQ Packed Mode (XCP 1.5)
f.dpm_mode         = ProtoField.uint8 ("xcpmc1.dpm.mode",         "DAQ_PACKED_MODE", base.DEC,
                                        {[0]="No packing",[1]="Element-grouped",[2]="Event-grouped"})
f.dpm_ts_mode      = ProtoField.uint8 ("xcpmc1.dpm.ts_mode",      "DPM_TIMESTAMP_MODE", base.HEX)
f.dpm_sample_count = ProtoField.uint16("xcpmc1.dpm.sample_count", "DPM_SAMPLE_COUNT",   base.DEC)

-- Time Correlation (XCP 1.5)
f.tc_set_props    = ProtoField.uint8 ("xcpmc1.tc.set_props",   "SET_PROPERTIES",          base.HEX)
f.tc_get_req      = ProtoField.uint8 ("xcpmc1.tc.get_req",     "GET_PROPERTIES_REQUEST",  base.HEX)
f.tc_cluster_id   = ProtoField.uint16("xcpmc1.tc.cluster_id",  "CLUSTER_ID",              base.DEC)
f.tc_slave_cfg    = ProtoField.uint8 ("xcpmc1.tc.slave_cfg",   "SLAVE_CONFIG",            base.HEX)
f.tc_obs_clocks   = ProtoField.uint8 ("xcpmc1.tc.obs_clocks",  "OBSERVABLE_CLOCKS",       base.HEX)
f.tc_sync_state   = ProtoField.uint8 ("xcpmc1.tc.sync_state",  "SYNC_STATE",              base.HEX)
f.tc_clock_info_b = ProtoField.uint8 ("xcpmc1.tc.clock_info",  "CLOCK_INFO",              base.HEX)
f.tc_trigger_info = ProtoField.uint8 ("xcpmc1.tc.trigger_info","TRIGGER_INFO",             base.HEX)
f.tc_payload_fmt  = ProtoField.uint8 ("xcpmc1.tc.payload_fmt", "PAYLOAD_FMT",             base.HEX)
f.tc_ts_slv_dw    = ProtoField.uint32("xcpmc1.tc.ts_slv_dw",   "Timestamp XCP Slave (DWORD)", base.DEC)
f.tc_ts_slv_dl    = ProtoField.uint64("xcpmc1.tc.ts_slv_dl",   "Timestamp XCP Slave (DLONG)", base.DEC)
f.tc_ts_gm_dw     = ProtoField.uint32("xcpmc1.tc.ts_gm_dw",    "Timestamp Grandmaster (DWORD)", base.DEC)
f.tc_ts_gm_dl     = ProtoField.uint64("xcpmc1.tc.ts_gm_dl",    "Timestamp Grandmaster (DLONG)", base.DEC)
f.tc_ts_ecu_dw    = ProtoField.uint32("xcpmc1.tc.ts_ecu_dw",   "Timestamp ECU (DWORD)",   base.DEC)
f.tc_ts_ecu_dl    = ProtoField.uint64("xcpmc1.tc.ts_ecu_dl",   "Timestamp ECU (DLONG)",   base.DEC)
f.tc_counter      = ProtoField.uint8 ("xcpmc1.tc.counter",     "Counter",                 base.DEC)
-- EV_STIM_TIMEOUT
f.stim_info_type  = ProtoField.uint8 ("xcpmc1.stim.info_type", "Info Type", base.DEC,
                                       {[0]="Event channel number", [1]="DAQ list number"})
f.stim_fail_type  = ProtoField.uint8 ("xcpmc1.stim.fail_type", "Failure Type", base.DEC,
                                       {[0]="Timeout", [1]="DTO CTR check failed"})
f.stim_number     = ProtoField.uint16("xcpmc1.stim.number",    "Channel/DAQ List Number", base.DEC)
-- EV_ECU_STATE_CHANGE
f.ecu_state_nr    = ProtoField.uint8 ("xcpmc1.ecu_state_nr",   "STATE_NUMBER",            base.DEC)

-- ── Field readers (parent dissectors) ────────────────────────────────────────
local can_id_field = Field.new("can.id")

-- Bitwise helpers (portable across Lua 5.2/5.4 and LuaJIT)
local _band, _brshift
if bit32 then
    _band, _brshift = bit32.band, bit32.rshift
elseif bit then
    _band, _brshift = bit.band, bit.rshift
else
    _band    = function(a, b) return a & b  end
    _brshift = function(a, n) return a >> n end
end

-- ── Helper functions ──────────────────────────────────────────────────────────
local function le16(tvb, offset)
    return tvb(offset, 2):le_uint()
end
local function le32(tvb, offset)
    return tvb(offset, 4):le_uint()
end

local function add_resources(tree, tvb, offset, label)
    local sub = tree:add(label .. " = 0x" .. string.format("%02X", tvb(offset,1):uint()))
    sub:add_le(f.res_cal_pag, tvb(offset, 1))
    sub:add_le(f.res_daq,     tvb(offset, 1))
    sub:add_le(f.res_stim,    tvb(offset, 1))
    sub:add_le(f.res_pgm,     tvb(offset, 1))
    sub:add_le(f.res_dbg,     tvb(offset, 1))
end

local function add_comm_mode_basic(tree, tvb, offset)
    local v   = tvb(offset,1):uint()
    local sub = tree:add("CommModeBasic = 0x" .. string.format("%02X", v))
    sub:add_le(f.byte_order,  tvb(offset, 1))
    local ag  = _band(_brshift(v, 1), 0x03)
    local ag_names = {[0]="BYTE", [1]="WORD", [2]="DWORD", [3]="reserved"}
    sub:add(tvb(offset,1), "Address Granularity: " .. (ag_names[ag] or tostring(ag)))
    sub:add_le(f.slave_block, tvb(offset, 1))
    sub:add_le(f.optional,    tvb(offset, 1))
end

-- ── Per-service CMD dissectors ────────────────────────────────────────────────
-- Returns (summary_string, last_service_code) for use in pinfo.cols.info

-- ── State tables (declared here so all functions below can close over them) ──
local last_cmd_per_conv         = {}  -- "src:sport->dst:dport" → last CMD opcode
local last_sub_per_conv         = {}  -- "src:sport->dst:dport" → last Level-1 sub-command
local response_fmt_per_conv     = {}  -- "slave->master" → 0=legacy, 1=ext-restricted, 2=ext-all
local max_cto_per_conv          = {}  -- "slave->master" → MAX_CTO from CONNECT response
local upload_string_per_conv    = {}  -- "slave->master" → remaining bytes to decode as ID string
local seg_info_mode_per_conv    = {}  -- "slave->master" → GET_SEGMENT_INFO req mode
local seg_info_seginfo_per_conv = {}  -- "slave->master" → GET_SEGMENT_INFO req segment_info byte
local sector_info_mode_per_conv = {}  -- "slave->master" → GET_SECTOR_INFO req mode

-- Dissect variable-length timestamp payload (XCP 1.5 extended format)
-- Returns number of bytes consumed
local function dissect_ts_payload(tvb, tree, offset, payload_fmt)
    local fmt_slv  = _band(payload_fmt, 0x03)
    local fmt_gm   = _band(_brshift(payload_fmt, 2), 0x03)
    local fmt_ecu  = _band(_brshift(payload_fmt, 4), 0x03)
    local has_clus = _band(payload_fmt, 0x40) ~= 0
    local pos = offset

    if fmt_slv == 1 and pos + 4 <= tvb:len() then
        tree:add_le(f.tc_ts_slv_dw, tvb(pos, 4)); pos = pos + 4
    elseif fmt_slv == 2 and pos + 8 <= tvb:len() then
        tree:add_le(f.tc_ts_slv_dl, tvb(pos, 8)); pos = pos + 8
    end
    if fmt_gm == 1 and pos + 4 <= tvb:len() then
        tree:add_le(f.tc_ts_gm_dw, tvb(pos, 4)); pos = pos + 4
    elseif fmt_gm == 2 and pos + 8 <= tvb:len() then
        tree:add_le(f.tc_ts_gm_dl, tvb(pos, 8)); pos = pos + 8
    end
    if fmt_ecu == 1 and pos + 4 <= tvb:len() then
        tree:add_le(f.tc_ts_ecu_dw, tvb(pos, 4)); pos = pos + 4
    elseif fmt_ecu == 2 and pos + 8 <= tvb:len() then
        tree:add_le(f.tc_ts_ecu_dl, tvb(pos, 8)); pos = pos + 8
    end
    if has_clus and pos + 3 <= tvb:len() then
        tree:add_le(f.tc_cluster_id, tvb(pos, 2)); pos = pos + 2
        tree:add_le(f.tc_counter,    tvb(pos, 1)); pos = pos + 1
    end
    if pos < tvb:len() then
        tree:add_le(f.tc_sync_state, tvb(pos, 1)); pos = pos + 1
    end
    return pos - offset
end

local function dissect_cmd(tvb, pinfo, tree)  -- luacheck: ignore pinfo
    local code = tvb(0, 1):uint()
    local name = CMD_NAMES[code] or string.format("CMD_0x%02X", code)

    tree:add_le(f.pid, tvb(0, 1))
    local len = tvb:len()

    if code == 0xFF then                        -- CONNECT
        if len >= 2 then tree:add_le(f.con_mode, tvb(1,1)) end

    elseif code == 0xF6 then                    -- SET_MTA
        if len >= 8 then
            tree:add_le(f.addr_ext, tvb(3,1))
            tree:add_le(f.address,  tvb(4,4))
        end

    elseif code == 0xF5 then                    -- UPLOAD
        if len >= 2 then tree:add_le(f.num_elem, tvb(1,1)) end

    elseif code == 0xF4 then                    -- SHORT_UPLOAD
        if len >= 8 then
            tree:add_le(f.num_elem, tvb(1,1))
            tree:add_le(f.addr_ext, tvb(3,1))
            tree:add_le(f.address,  tvb(4,4))
        end

    elseif code == 0xF3 then                    -- BUILD_CHECKSUM
        if len >= 8 then tree:add(le32(tvb,4), "Block Size = " .. le32(tvb,4)) end

    elseif code == 0xF0                         -- DOWNLOAD
        or code == 0xEF then                    -- DOWNLOAD_NEXT
        if len >= 2 then
            tree:add_le(f.num_elem, tvb(1,1))
            if len > 2 then tree:add_le(f.data_bytes, tvb(2, len-2)) end
        end

    elseif code == 0xEE then                    -- DOWNLOAD_MAX
        if len > 1 then tree:add_le(f.data_bytes, tvb(1, len-1)) end

    elseif code == 0xED then                    -- SHORT_DOWNLOAD
        if len >= 8 then
            tree:add_le(f.num_elem, tvb(1,1))
            tree:add_le(f.addr_ext, tvb(3,1))
            tree:add_le(f.address,  tvb(4,4))
            if len > 8 then tree:add_le(f.data_bytes, tvb(8, len-8)) end
        end

    elseif code == 0xEC then                    -- MODIFY_BITS
        if len >= 6 then
            tree:add_le(f.shift_val, tvb(1,1))
            tree:add_le(f.and_mask,  tvb(2,2))
            tree:add_le(f.xor_mask,  tvb(4,2))
        end

    elseif code == 0xFA then                    -- GET_ID
        if len >= 2 then tree:add(tvb(1,1), "Requested ID Type: " .. get_id_type_name(tvb(1,1):uint())) end

    elseif code == 0xF8 then                    -- GET_SEED
        if len >= 3 then
            tree:add(tvb(1,1), "Mode: " .. (tvb(1,1):uint()==0 and "first part" or "remaining part"))
            tree:add(tvb(2,1), "Resource: " .. (tvb(2,1):uint()==0 and "Resource" or "Don't care"))
        end

    elseif code == 0xF7 then                    -- UNLOCK
        if len >= 2 then
            tree:add_le(f.seed_len, tvb(1,1))
            if len > 2 then tree:add_le(f.data_bytes, tvb(2, len-2)) end
        end

    elseif code == 0xE3 then                    -- CLEAR_DAQ_LIST
        if len >= 4 then tree:add_le(f.daq_list_nr, tvb(2,2)) end

    elseif code == 0xE2 then                    -- SET_DAQ_PTR
        if len >= 6 then
            tree:add_le(f.daq_list_nr, tvb(2,2))
            tree:add_le(f.odt_number,  tvb(4,1))
            tree:add_le(f.odt_entry,   tvb(5,1))
        end

    elseif code == 0xE1 then                    -- WRITE_DAQ
        if len >= 8 then
            tree:add(tvb(1,1), "BIT_OFFSET = " .. tvb(1,1):uint())
            tree:add(tvb(2,1), "SIZE_OF_DAQ_ELEMENT = " .. tvb(2,1):uint())
            tree:add_le(f.addr_ext, tvb(3,1))
            tree:add_le(f.address,  tvb(4,4))
        end

    elseif code == 0xE0 then                    -- SET_DAQ_LIST_MODE
        if len >= 8 then
            tree:add_le(f.daq_list_nr, tvb(2,2))
            tree:add_le(f.event_ch_nr, tvb(4,2))
        end

    elseif code == 0xDF then                    -- GET_DAQ_LIST_MODE
        if len >= 4 then tree:add_le(f.daq_list_nr, tvb(2,2)) end

    elseif code == 0xDE then                    -- START_STOP_DAQ_LIST
        if len >= 4 then
            local modes = {[0]="STOP",[1]="START",[2]="SELECT"}
            tree:add(tvb(1,1), "Mode: " .. (modes[tvb(1,1):uint()] or "UNKNOWN"))
            tree:add_le(f.daq_list_nr, tvb(2,2))
        end

    elseif code == 0xDD then                    -- START_STOP_SYNCH
        if len >= 2 then
            local modes = {[0]="STOP_ALL",[1]="START_SELECTED",[2]="STOP_SELECTED"}
            tree:add(tvb(1,1), "Mode: " .. (modes[tvb(1,1):uint()] or "UNKNOWN"))
        end

    elseif code == 0xD5 then                    -- ALLOC_DAQ
        if len >= 4 then tree:add_le(f.daq_count, tvb(2,2)) end

    elseif code == 0xD4 then                    -- ALLOC_ODT
        if len >= 6 then
            tree:add_le(f.daq_list_nr, tvb(2,2))
            tree:add_le(f.odt_count,   tvb(4,1))
        end

    elseif code == 0xD3 then                    -- ALLOC_ODT_ENTRY
        if len >= 6 then
            tree:add_le(f.daq_list_nr, tvb(2,2))
            tree:add_le(f.odt_number,  tvb(4,1))
            local count = tvb(5,1):uint()
            tree:add(tvb(5,1), "ODT Entries Count: " .. count)
        end

    elseif code == 0xD8 then                    -- GET_DAQ_LIST_INFO
        if len >= 4 then tree:add_le(f.daq_list_nr, tvb(2,2)) end

    elseif code == 0xD7 then                    -- GET_DAQ_EVENT_INFO
        if len >= 4 then tree:add_le(f.event_ch_nr, tvb(2,2)) end

    elseif code == 0xD1 then                    -- PROGRAM_CLEAR
        if len >= 8 then tree:add_le(f.pgm_clr_range, tvb(4,4)) end

    elseif code == 0xD0                         -- PROGRAM
        or code == 0xCA then                    -- PROGRAM_NEXT
        if len >= 2 then
            tree:add_le(f.num_elem, tvb(1,1))
            if len > 2 then tree:add_le(f.data_bytes, tvb(2, len-2)) end
        end

    elseif code == 0xCC then                    -- PROGRAM_PREPARE
        if len >= 4 then tree:add_le(f.pgm_code_size, tvb(2,2)) end

    elseif code == 0xCD then                    -- GET_SECTOR_INFO
        if len >= 3 then tree:add_le(f.pgm_sector_nr, tvb(2,1)) end

    elseif code == 0xC0 then                    -- LEVEL1_CMD (GET_VERSION / DAQ_PACKED_MODE)
        if len >= 2 then
            local sub = tvb(1,1):uint()
            if sub == 0x00 then                 -- GET_VERSION
                tree:add(tvb(1,1), "Sub-Command: GET_VERSION (0x00)")
            elseif sub == 0x01 then             -- SET_DAQ_PACKED_MODE
                tree:add(tvb(1,1), "Sub-Command: SET_DAQ_PACKED_MODE (0x01)")
                if len >= 5 then
                    tree:add_le(f.daq_list_nr, tvb(2,2))
                    tree:add_le(f.dpm_mode,    tvb(4,1))
                    local dpm = tvb(4,1):uint()
                    if (dpm == 1 or dpm == 2) and len >= 8 then
                        local tsm = tvb(5,1):uint()
                        local tss = tree:add_le(f.dpm_ts_mode, tvb(5,1))
                        local ptsm_names = {[0]="last sample",[1]="first sample"}
                        tss:add(tvb(5,1), "  PTSM = " .. (_band(tsm,0x03)) ..
                            " (" .. (ptsm_names[_band(tsm,0x03)] or "reserved") .. ")")
                        tree:add_le(f.dpm_sample_count, tvb(6,2))
                    end
                end
            elseif sub == 0x02 then             -- GET_DAQ_PACKED_MODE
                tree:add(tvb(1,1), "Sub-Command: GET_DAQ_PACKED_MODE (0x02)")
                if len >= 4 then tree:add_le(f.daq_list_nr, tvb(2,2)) end
            else
                tree:add(tvb(1,1), string.format("Sub-Command: 0x%02X (unknown)", sub))
                if len > 2 then tree:add_le(f.remainder, tvb(2, len-2)) end
            end
        end

    elseif code == 0xC5 then                    -- DTO_CTR_PROPERTIES
        if len >= 7 then
            local mod = tvb(1,1):uint()
            local ms = tree:add(tvb(1,1), string.format("MODIFIER = 0x%02X", mod))
            ms:add(tvb(1,1), "  MODIFY_RELATED_EVENT = " .. _band(mod,0x01))
            ms:add(tvb(1,1), "  MODIFY_DAQ_MODE = "      .. _band(_brshift(mod,1),0x01))
            ms:add(tvb(1,1), "  MODIFY_STIM_MODE = "     .. _band(_brshift(mod,2),0x01))
            tree:add_le(f.event_ch_nr, tvb(2,2))
            tree:add(tvb(4,2), "RELATED_EVENT_CHANNEL_NUMBER = " .. le16(tvb,4))
            local mode = tvb(6,1):uint()
            local mds = tree:add(tvb(6,1), string.format("MODE = 0x%02X", mode))
            mds:add(tvb(6,1), "  DAQ_MODE = "  .. _band(mode,0x01) .. " (" ..
                ((_band(mode,0x01)==0) and "INSERT_COUNTER" or "INSERT_STIM_COUNTER_COPY") .. ")")
            mds:add(tvb(6,1), "  STIM_MODE = " .. _band(_brshift(mode,1),0x01) .. " (" ..
                ((_band(_brshift(mode,1),0x01)==0) and "DO_NOT_CHECK_COUNTER" or "CHECK_COUNTER") .. ")")
        end

    elseif code == 0xF2 then                    -- TRANSPORT_LAYER_CMD
        if len >= 2 then
            local sub_code = tvb(1,1):uint()
            tree:add(tvb(1,1), string.format("Sub-Command: 0x%02X", sub_code))

            if sub_code == 0xFF and len >= 6 then       -- GET_SLAVE_ID
                -- CAN variant: bytes 2-4 are ASCII "XCP" (0x58 0x43 0x50)
                if len <= 8 or (tvb(2,1):uint() == 0x58 and tvb(3,1):uint() == 0x43
                                and tvb(4,1):uint() == 0x50) then
                    tree:add(tvb(1,1), "  → GET_SLAVE_ID (CAN)")
                    local mode = tvb(5,1):uint()
                    tree:add(tvb(5,1), "MODE = " .. mode .. " (" ..
                        (mode == 0 and "identify by echo" or
                         mode == 1 and "confirm by inverse echo" or "unknown") .. ")")
                else
                    tree:add(tvb(1,1), "  → GET_SLAVE_ID (ETH)")
                    tree:add(tvb(2,2), "Response Port = " .. le16(tvb,2))
                    tree:add(tvb(4,4), string.format("Multicast Address = %d.%d.%d.%d",
                        tvb(4,1):uint(), tvb(5,1):uint(), tvb(6,1):uint(), tvb(7,1):uint()))
                    if len >= 21 then
                        local ipv = tvb(20,1):uint()
                        tree:add(tvb(20,1), "IP_VERSION = " .. ipv ..
                            " (" .. (ipv == 0 and "IPv4" or "reserved") .. ")")
                    end
                end

            elseif sub_code == 0xFE and len >= 4 then   -- GET_DAQ_ID (CAN)
                tree:add(tvb(1,1), "  → GET_DAQ_ID (CAN)")
                tree:add(tvb(2,2), "DAQ_LIST_NUMBER = " .. le16(tvb,2))

            elseif sub_code == 0xFD then
                if len >= 21 then                       -- GET_SLAVE_ID_EXTENDED (ETH)
                    tree:add(tvb(1,1), "  → GET_SLAVE_ID_EXTENDED (ETH)")
                    tree:add(tvb(2,2), "Response Port = " .. le16(tvb,2))
                    tree:add(tvb(4,4), string.format("Multicast Address = %d.%d.%d.%d",
                        tvb(4,1):uint(), tvb(5,1):uint(), tvb(6,1):uint(), tvb(7,1):uint()))
                    if len >= 21 then
                        local mode = tvb(20,1):uint()
                        tree:add(tvb(20,1), "Mode = 0x" .. string.format("%02X", mode) ..
                            " (IP_VERSION = " .. ((_band(mode,0x01) == 0) and "IPv4" or "reserved") .. ")")
                    end
                elseif len >= 8 then                    -- SET_DAQ_ID (CAN)
                    tree:add(tvb(1,1), "  → SET_DAQ_ID (CAN)")
                    tree:add(tvb(2,2), "DAQ_LIST_NUMBER = " .. le16(tvb,2))
                    tree:add(tvb(4,4), string.format("CAN Identifier = 0x%08X", le32(tvb,4)))
                elseif len > 2 then
                    tree:add_le(f.remainder, tvb(2, len-2))
                end

            elseif sub_code == 0xFC and len >= 31 then  -- SET_SLAVE_IP_ADDRESS (ETH)
                tree:add(tvb(1,1), "  → SET_SLAVE_IP_ADDRESS (ETH)")
                tree:add(tvb(2,2), "Response Port = " .. le16(tvb,2))
                tree:add(tvb(4,4), string.format("Multicast Address = %d.%d.%d.%d",
                    tvb(4,1):uint(), tvb(5,1):uint(), tvb(6,1):uint(), tvb(7,1):uint()))
                local mode = tvb(20,1):uint()
                tree:add(tvb(20,1), "Mode = 0x" .. string.format("%02X", mode) ..
                    " (IP_VERSION = " .. ((_band(mode,0x01) == 0) and "IPv4" or "reserved") .. ")")
                tree:add(tvb(21,6), string.format("MAC Address = %02x:%02x:%02x:%02x:%02x:%02x",
                    tvb(21,1):uint(), tvb(22,1):uint(), tvb(23,1):uint(),
                    tvb(24,1):uint(), tvb(25,1):uint(), tvb(26,1):uint()))
                tree:add(tvb(27,4), string.format("Assigned IP = %d.%d.%d.%d",
                    tvb(27,1):uint(), tvb(28,1):uint(), tvb(29,1):uint(), tvb(30,1):uint()))

            elseif sub_code == 0xFA and len >= 5 then   -- GET_DAQ_CLOCK_MULTICAST (ETH)
                tree:add(tvb(1,1), "  → GET_DAQ_CLOCK_MULTICAST")
                tree:add_le(f.tc_cluster_id, tvb(2,2))
                tree:add_le(f.tc_counter,    tvb(4,1))
            elseif len > 2 then
                tree:add_le(f.remainder, tvb(2, len-2))
            end
        end

    elseif code == 0xC6 then                    -- TIME_CORRELATION_PROPERTIES
        if len >= 6 then
            local sp = tvb(1,1):uint()
            local spn = tree:add_le(f.tc_set_props, tvb(1,1))
            spn:add(tvb(1,1), string.format("  RESPONSE_FMT = %d (%s)",
                _band(sp,0x03), RESPONSE_FMT_NAMES[_band(sp,0x03)] or "?"))
            spn:add(tvb(1,1), string.format("  TIME_SYNC_BRIDGE = %d", _band(_brshift(sp,2),0x03)))
            spn:add(tvb(1,1), string.format("  SET_CLUSTER_ID = %d",   _band(_brshift(sp,4),0x01)))
            tree:add_le(f.tc_get_req,    tvb(2,1))
            tree:add(tvb(3,1), "RESERVED")
            tree:add_le(f.tc_cluster_id, tvb(4,2))
        end

    elseif code == 0xF9 then                    -- SET_REQUEST
        if len >= 4 then
            local m = tvb(1,1):uint()
            local ms = tree:add(tvb(1,1), string.format("MODE = 0x%02X", m))
            ms:add(tvb(1,1), "  STORE_DAQ_REQ = " .. _band(_brshift(m,3),1))
            ms:add(tvb(1,1), "  CLEAR_DAQ_REQ = " .. _band(_brshift(m,2),1))
            ms:add(tvb(1,1), "  STORE_CAL_REQ = " .. _band(_brshift(m,1),1))
            ms:add(tvb(1,1), "  CLEAR_CAL_REQ = " .. _band(m,1))
            tree:add(tvb(2,2), "SESSION_CONFIGURATION_ID = " .. le16(tvb,2))
        end

    elseif code == 0xF1 then                    -- USER_CMD
        if len >= 2 then
            tree:add(tvb(1,1), "SUB_COMMAND_CODE = " .. tvb(1,1):uint())
            if len > 2 then tree:add_le(f.data_bytes, tvb(2, len-2)) end
        end

    elseif code == 0xEB then                    -- SET_CAL_PAGE
        if len >= 4 then
            local m = tvb(1,1):uint()
            local ms = tree:add(tvb(1,1), string.format("MODE = 0x%02X", m))
            ms:add(tvb(1,1), "  ALL = " .. _band(_brshift(m,7),1))
            ms:add(tvb(1,1), "  XCP = " .. _band(_brshift(m,1),1))
            ms:add(tvb(1,1), "  ECU = " .. _band(m,1))
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "PAGE_NUMBER = " .. tvb(3,1):uint())
        end

    elseif code == 0xEA then                    -- GET_CAL_PAGE (cmd)
        if len >= 4 then
            tree:add(tvb(1,1), string.format("MODE = 0x%02X", tvb(1,1):uint()))
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "PAGE_NUMBER = " .. tvb(3,1):uint())
        end

    elseif code == 0xE8 then                    -- GET_SEGMENT_INFO
        if len >= 5 then
            local m = tvb(1,1):uint()
            tree:add(tvb(1,1), "MODE = " .. m)
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "SEGMENT_INFO = " .. tvb(3,1):uint())
            tree:add(tvb(4,1), "MAPPING_INDEX = " .. tvb(4,1):uint())
        end

    elseif code == 0xE7 then                    -- GET_PAGE_INFO
        if len >= 4 then
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "PAGE_NUMBER = " .. tvb(3,1):uint())
        end

    elseif code == 0xE6 then                    -- SET_SEGMENT_MODE
        if len >= 3 then
            local freeze = _band(tvb(1,1):uint(), 0x01)
            tree:add(tvb(1,1), "FREEZE = " .. freeze)
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
        end

    elseif code == 0xE5 then                    -- GET_SEGMENT_MODE
        if len >= 3 then
            tree:add(tvb(2,1), "SEGMENT_NUMBER = " .. tvb(2,1):uint())
        end

    elseif code == 0xE4 then                    -- COPY_CAL_PAGE
        if len >= 5 then
            tree:add(tvb(1,1), "SOURCE_SEGMENT = " .. tvb(1,1):uint())
            tree:add(tvb(2,1), "SOURCE_PAGE = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "DESTINATION_SEGMENT = " .. tvb(3,1):uint())
            tree:add(tvb(4,1), "DESTINATION_PAGE = " .. tvb(4,1):uint())
        end

    elseif code == 0xCB then                    -- PROGRAM_FORMAT
        if len >= 5 then
            tree:add(tvb(1,1), "COMPRESSION_METHOD = " .. tvb(1,1):uint())
            tree:add(tvb(2,1), "ENCRYPTION_METHOD = " .. tvb(2,1):uint())
            tree:add(tvb(3,1), "PROGRAMMING_METHOD = " .. tvb(3,1):uint())
            tree:add(tvb(4,1), "ACCESS_METHOD = " .. tvb(4,1):uint())
        end

    elseif code == 0xC9 then                    -- PROGRAM_MAX
        if len > 1 then tree:add_le(f.data_bytes, tvb(1, len-1)) end

    elseif code == 0xC8 then                    -- PROGRAM_VERIFY
        if len >= 8 then
            local vm = tvb(1,1):uint()
            tree:add(tvb(1,1), "VERIFICATION_MODE = " .. vm ..
                " (" .. (vm == 0 and "request slave to start internal verification"
                               or "send verification value") .. ")")
            tree:add(tvb(2,2), "VERIFICATION_TYPE = " .. le16(tvb,2))
            tree:add(tvb(4,4), "VERIFICATION_VALUE = " .. le32(tvb,4))
        end

    elseif code == 0xC7 then                    -- WRITE_DAQ_MULTIPLE
        if len >= 2 then
            local count = tvb(1,1):uint()
            tree:add(tvb(1,1), "NUMBER_OF_ELEMENTS = " .. count)
            for i = 0, count-1 do
                local base = 2 + i * 8
                if base + 8 <= len then
                    local es = tree:add(tvb(base,8), string.format("Entry %d", i))
                    es:add(tvb(base,1),   "BIT_OFFSET = " .. tvb(base,1):uint())
                    es:add(tvb(base+1,1), "SIZE_OF_DAQ_ELEMENT = " .. tvb(base+1,1):uint())
                    es:add(tvb(base+2,4), string.format("ADDRESS = 0x%08X", le32(tvb, base+2)))
                    es:add(tvb(base+6,1), string.format("ADDRESS_EXTENSION = 0x%02X", tvb(base+6,1):uint()))
                end
            end
        end

    end
    local decoded_len = 1  -- at minimum the PID byte
    if len > decoded_len then
        -- already handled above case-by-case; remainder is informational
    end

    return "→ " .. name
end

-- ── Per-service RESP dissectors ───────────────────────────────────────────────
-- last_cmd is carried in pinfo.private so we can correlate CMD/RESP.
local function dissect_resp(tvb, pinfo, tree, last_cmd, conv_key, last_sub)
    local code = tvb(0, 1):uint()
    local len  = tvb:len()

    tree:add_le(f.resp_pid, tvb(0, 1))

    if code == 0xFF then                        -- Positive response
        local cmd_name = CMD_NAMES[last_cmd] or string.format("0x%02X", last_cmd or 0)
        local sub = tree:add("Positive Response to " .. cmd_name)

        if last_cmd == 0xFF then                -- CONNECT
            if len >= 8 then
                add_resources(sub, tvb, 1, "Resources")
                add_comm_mode_basic(sub, tvb, 2)
                sub:add_le(f.max_cto,   tvb(3,1))
                sub:add_le(f.max_dto,   tvb(4,2))
                sub:add_le(f.proto_ver, tvb(6,1))
                sub:add_le(f.trans_ver, tvb(7,1))
                -- Store MAX_CTO for EV_TIME_SYNC format selection
                if conv_key then
                    max_cto_per_conv[conv_key] = tvb(3,1):uint()
                end
            end

        elseif last_cmd == 0xFD then            -- GET_STATUS
            if len >= 6 then
                local ss = sub:add("Session Status = 0x" .. string.format("%02X", tvb(1,1):uint()))
                ss:add_le(f.sess_store_cal,    tvb(1,1))
                ss:add_le(f.sess_cal_pag_lost, tvb(1,1))
                ss:add_le(f.sess_store_daq,    tvb(1,1))
                ss:add_le(f.sess_clear_daq,    tvb(1,1))
                ss:add_le(f.sess_daq_cfg_lost, tvb(1,1))
                ss:add_le(f.sess_daq_running,  tvb(1,1))
                ss:add_le(f.sess_resume,       tvb(1,1))
                add_resources(sub, tvb, 2, "Protected Resources")
                sub:add_le(f.sess_cfg_id, tvb(4,2))
            end

        elseif last_cmd == 0xFA then            -- GET_ID
            if len >= 8 then
                local mode_byte  = tvb(1,1):uint()
                local xfer_mode  = _band(mode_byte, 0x01)  -- 1=inline, 0=via UPLOAD
                local compressed = _band(mode_byte, 0x02) ~= 0
                sub:add(tvb(1,1), "Mode: transferMode=" .. (xfer_mode == 1 and "inline" or "via UPLOAD")
                                  .. ", compressedEncrypted=" .. tostring(compressed))
                sub:add_le(f.id_length, tvb(4,4))
                local id_len = tvb(4,4):le_uint()
                if xfer_mode == 1 and len > 8 then
                    local data_len = math.min(len - 8, id_len)
                    if compressed then
                        sub:add_le(f.data_bytes, tvb(8, data_len))
                    else
                        sub:add(tvb(8, data_len), "ID String: " .. tvb(8, data_len):string())
                    end
                elseif xfer_mode == 0 and not compressed and id_len > 0 then
                    upload_string_per_conv[conv_key] = id_len
                end
            end

        elseif last_cmd == 0xF8 then            -- GET_SEED
            if len >= 2 then
                sub:add_le(f.seed_len, tvb(1,1))
                if len > 2 then sub:add_le(f.data_bytes, tvb(2, len-2)) end
            end

        elseif last_cmd == 0xF7 then            -- UNLOCK
            if len >= 2 then add_resources(sub, tvb, 1, "CurrentProtection") end

        elseif last_cmd == 0xF5 then            -- UPLOAD
            if len > 1 then
                local remaining = upload_string_per_conv[conv_key]
                if remaining and remaining > 0 then
                    local data_len = math.min(len - 1, remaining)
                    sub:add(tvb(1, data_len), "ID String: " .. tvb(1, data_len):string())
                    local new_remaining = remaining - data_len
                    upload_string_per_conv[conv_key] = new_remaining > 0 and new_remaining or nil
                else
                    sub:add_le(f.data_bytes, tvb(1, len-1))
                end
            end

        elseif last_cmd == 0xF3 then            -- BUILD_CHECKSUM
            if len >= 8 then
                sub:add_le(f.chk_method, tvb(1,1))
                sub:add_le(f.checksum,   tvb(4,4))
            end

        elseif last_cmd == 0xDC then            -- GET_DAQ_CLOCK
            local rfmt = (conv_key and response_fmt_per_conv[conv_key]) or 0
            local mcto = (conv_key and max_cto_per_conv[conv_key]) or 255
            if rfmt == 0 or mcto == 8 then
                -- Legacy: bytes 1 reserved, 2 TRIGGER_INFO, 3 PAYLOAD_FMT/reserved, 4-7 timestamp
                if len >= 8 then
                    sub:add_le(f.timestamp, tvb(4,4))
                end
            else
                -- Extended format
                if len >= 4 then
                    sub:add_le(f.tc_trigger_info, tvb(2,1))
                    sub:add_le(f.tc_payload_fmt,  tvb(3,1))
                    dissect_ts_payload(tvb, sub, 4, tvb(3,1):uint())
                end
            end

        elseif last_cmd == 0xFB then            -- GET_COMM_MODE_INFO
            if len >= 8 then
                local co = tvb(2,1):uint()
                local cos = sub:add(tvb(2,1), string.format("COMM_MODE_OPTIONAL = 0x%02X", co))
                cos:add(tvb(2,1), "  MASTER_BLOCK_MODE = " .. ((_band(co,0x01)~=0) and "TRUE" or "FALSE"))
                cos:add(tvb(2,1), "  INTERLEAVED_MODE = " .. ((_band(co,0x02)~=0) and "TRUE" or "FALSE"))
                sub:add(tvb(4,1), "MAX_BS = " .. tvb(4,1):uint())
                sub:add(tvb(5,1), "MIN_ST = " .. tvb(5,1):uint() .. "x100ns")
                sub:add(tvb(6,1), "QUEUE_SIZE = " .. tvb(6,1):uint())
                sub:add(tvb(7,1), string.format("XCP_DRIVER_VERSION = 0x%02X", tvb(7,1):uint()))
            end

        elseif last_cmd == 0xEA then            -- GET_CAL_PAGE
            if len >= 4 then
                sub:add(tvb(2,1), "Segment Number = " .. tvb(2,1):uint())
                sub:add(tvb(3,1), "Page Number = " .. tvb(3,1):uint())
            end

        elseif last_cmd == 0xE9 then            -- GET_PAG_PROCESSOR_INFO
            if len >= 3 then
                sub:add(tvb(1,1), "MAX_SEGMENTS = " .. tvb(1,1):uint())
                local pp = tvb(2,1):uint()
                local freeze = _band(pp, 0x01)
                sub:add(tvb(2,1), string.format(
                    "PAG_PROPERTIES = 0x%02X  (FREEZE_SUPPORTED: %s)",
                    pp, freeze == 1 and "yes — segments can be set to FREEZE mode"
                             or "no — segments cannot be set to FREEZE mode"))
            end

        elseif last_cmd == 0xE8 then            -- GET_SEGMENT_INFO
            local seg_mode    = conv_key and seg_info_mode_per_conv[conv_key] or 0
            local seg_seginfo = conv_key and seg_info_seginfo_per_conv[conv_key] or 0
            if seg_mode == 0 then
                -- Mode 0: basic address info — bytes[4..7] = address or length
                if len >= 8 then
                    if seg_seginfo == 0 then
                        sub:add(tvb(4,4), string.format("ADDRESS = 0x%08X", le32(tvb,4)))
                    else
                        sub:add(tvb(4,4), "LENGTH = " .. le32(tvb,4))
                    end
                end
            elseif seg_mode == 1 then
                -- Mode 1: standard segment info
                if len >= 6 then
                    sub:add(tvb(1,1), "MAX_PAGES = " .. tvb(1,1):uint())
                    sub:add(tvb(2,1), string.format("ADDRESS_EXTENSION = 0x%02X", tvb(2,1):uint()))
                    sub:add(tvb(3,1), "MAX_MAPPING = " .. tvb(3,1):uint())
                    sub:add(tvb(4,1), "COMPRESSION_METHOD = " .. tvb(4,1):uint())
                    sub:add(tvb(5,1), "ENCRYPTION_METHOD = " .. tvb(5,1):uint())
                end
            elseif seg_mode == 2 then
                -- Mode 2: address mapping info — bytes[4..7] = DWORD
                if len >= 8 then
                    local map_labels = {"SOURCE_ADDRESS","DESTINATION_ADDRESS","LENGTH"}
                    local lbl = map_labels[seg_seginfo + 1] or "MAPPING_INFO"
                    sub:add(tvb(4,4), string.format("%s = 0x%08X", lbl, le32(tvb,4)))
                end
            else
                if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
            end

        elseif last_cmd == 0xE7 then            -- GET_PAGE_INFO
            if len >= 3 then
                local pp = tvb(1,1):uint()
                sub:add(tvb(1,1), string.format("PAGE_PROPERTIES = 0x%02X (ECU_ACCESS=%d, XCP_WRITE=%d, XCP_READ=%d)",
                    pp, _band(pp,0x03), _band(_brshift(pp,2),0x03), _band(_brshift(pp,4),0x03)))
                sub:add(tvb(2,1), "INIT_SEGMENT = " .. tvb(2,1):uint())
            end

        elseif last_cmd == 0xE5 then            -- GET_SEGMENT_MODE
            if len >= 3 then
                local m = tvb(2,1):uint()
                sub:add(tvb(2,1), string.format("MODE = 0x%02X (FREEZE=%d)", m, _band(m,0x01)))
            end

        elseif last_cmd == 0xDA then            -- GET_DAQ_PROCESSOR_INFO
            if len >= 8 then
                local dp = tvb(1,1):uint()
                local dsub = sub:add(tvb(1,1), string.format("DAQ_PROPERTIES = 0x%02X", dp))
                dsub:add(tvb(1,1), "  DAQ_CONFIG_TYPE = " .. ((_band(dp,0x01)~=0) and "DYNAMIC" or "STATIC"))
                dsub:add(tvb(1,1), "  PRESCALER_SUPPORTED = " .. _band(_brshift(dp,1),1))
                dsub:add(tvb(1,1), "  RESUME_SUPPORTED = " .. _band(_brshift(dp,2),1))
                dsub:add(tvb(1,1), "  BIT_STIM_SUPPORTED = " .. _band(_brshift(dp,3),1))
                dsub:add(tvb(1,1), "  TIMESTAMP_SUPPORTED = " .. _band(_brshift(dp,4),1))
                local oit_names = {[0]="no overload indication",[1]="PID_OFF indication",[2]="Event packet",[3]="reserved"}
                dsub:add(tvb(1,1), "  OVERLOAD_INDICATION_TYPE = " .. (oit_names[_band(_brshift(dp,5),0x03)] or "?"))
                dsub:add(tvb(1,1), "  PID_OFF_SUPPORTED = " .. _band(_brshift(dp,7),1))
                sub:add(tvb(2,2), "MAX_DAQ = " .. le16(tvb,2))
                sub:add(tvb(4,2), "MAX_EVENT = " .. le16(tvb,4))
                sub:add(tvb(6,1), "MIN_DAQ = " .. tvb(6,1):uint())
                local op = tvb(7,1):uint()
                local opt_names = {[0]="DEFAULT",[1]="ODT_TYPE_16",[2]="ODT_TYPE_32",[3]="ODT_TYPE_64",[4]="ODT_TYPE_X",[5]="NO_OPTIMIZATION"}
                local aet_names = {[0]="DAQ_ADDR_EXT_FREE",[1]="SAME_WITHIN_ODT",[2]="SAME_WITHIN_DAQ"}
                local ift_names = {[0]="ABSOLUTE_ODT_NUMBER",[1]="REL_ODT_ABS_DAQ_BYTE",[2]="REL_ODT_ABS_DAQ_WORD",[3]="REL_ODT_ABS_DAQ_WORD_ALIGNED"}
                local ks = sub:add(tvb(7,1), string.format("DAQ_KEY_BYTE = 0x%02X", op))
                ks:add(tvb(7,1), "  OPTIMISATION_TYPE = " .. (opt_names[_band(op,0x0F)] or "RESERVED"))
                ks:add(tvb(7,1), "  ADDRESS_EXTENSION_TYPE = " .. (aet_names[_band(_brshift(op,4),0x03)] or "?"))
                ks:add(tvb(7,1), "  IDENTIFICATION_FIELD_TYPE = " .. (ift_names[_band(_brshift(op,6),0x03)] or "?"))
            end

        elseif last_cmd == 0xD9 then            -- GET_DAQ_RESOLUTION_INFO
            if len >= 8 then
                local ts_mode = tvb(5,1):uint()
                sub:add(tvb(1,1), "GRANULARITY_ODT_ENTRY_SIZE_DAQ = " .. tvb(1,1):uint())
                sub:add(tvb(2,1), "MAX_ODT_ENTRY_SIZE_DAQ = " .. tvb(2,1):uint())
                sub:add(tvb(3,1), "GRANULARITY_ODT_ENTRY_SIZE_STIM = " .. tvb(3,1):uint())
                sub:add(tvb(4,1), "MAX_ODT_ENTRY_SIZE_STIM = " .. tvb(4,1):uint())
                local tss = sub:add(tvb(5,1), string.format("TIMESTAMP_MODE = 0x%02X", ts_mode))
                local ts_size = _band(ts_mode,0x07)
                local ts_size_str = ts_size == 0 and "no timestamp" or ts_size == 3 and "not allowed (reserved)" or tostring(ts_size)
                tss:add(tvb(5,1), "  TIMESTAMP_SIZE = " .. ts_size_str)
                tss:add(tvb(5,1), "  TIMESTAMP_FIXED = " .. ((_band(_brshift(ts_mode,3),1)~=0) and "TRUE" or "FALSE"))
                tss:add(tvb(5,1), "  TIMESTAMP_UNIT = " .. (TIME_UNITS[_band(_brshift(ts_mode,4),0x0F)] or "?"))
                sub:add(tvb(6,2), "TIMESTAMP_TICKS = " .. le16(tvb,6))
            end

        elseif last_cmd == 0xDF then            -- GET_DAQ_LIST_MODE
            if len >= 8 then
                local m = tvb(1,1):uint()
                local ms = sub:add(tvb(1,1), string.format("MODE = 0x%02X", m))
                ms:add(tvb(1,1), "  SELECTED = " .. _band(m,1))
                ms:add(tvb(1,1), "  DIRECTION (STIM) = " .. _band(_brshift(m,1),1))
                ms:add(tvb(1,1), "  TIMESTAMP = " .. _band(_brshift(m,4),1))
                ms:add(tvb(1,1), "  PID_OFF = " .. _band(_brshift(m,5),1))
                ms:add(tvb(1,1), "  RUNNING = " .. _band(_brshift(m,6),1))
                ms:add(tvb(1,1), "  RESUME = " .. _band(_brshift(m,7),1))
                sub:add(tvb(4,2), "CURRENT_EVENT_CHANNEL = " .. le16(tvb,4))
                sub:add(tvb(6,1), "CURRENT_PRESCALER = " .. tvb(6,1):uint())
                sub:add(tvb(7,1), "CURRENT_PRIORITY = " .. tvb(7,1):uint())
            end

        elseif last_cmd == 0xD8 then            -- GET_DAQ_LIST_INFO
            if len >= 8 then
                local dp = tvb(1,1):uint()
                local dlt_names = {[0]="not allowed",[1]="DAQ",[2]="STIM",[3]="DAQ_STIM"}
                local dps = sub:add(tvb(1,1), string.format("DAQ_LIST_PROPERTIES = 0x%02X", dp))
                dps:add(tvb(1,1), "  VARIABLE = " .. ((_band(dp,0x01)~=0) and "DYNAMIC" or "STATIC"))
                dps:add(tvb(1,1), "  EVENT_FIXED = " .. ((_band(dp,0x02)~=0) and "fixed" or "configurable"))
                dps:add(tvb(1,1), "  DAQ_LIST_TYPE = " .. (dlt_names[_band(_brshift(dp,2),0x03)] or "?"))
                sub:add(tvb(2,1), "MAX_ODT = " .. tvb(2,1):uint())
                sub:add(tvb(3,1), "MAX_ODT_ENTRIES = " .. tvb(3,1):uint())
                sub:add(tvb(4,2), "FIXED_EVENT = " .. le16(tvb,4))
                if len > 6 then sub:add_le(f.first_pid, tvb(6,1)) end
            end

        elseif last_cmd == 0xD7 then            -- GET_DAQ_EVENT_INFO
            if len >= 8 then
                local ep = tvb(1,1):uint()
                local es = sub:add(tvb(1,1), string.format("DAQ_EVENT_PROPERTIES = 0x%02X", ep))
                local ect_names = {[0]="not allowed",[1]="DAQ only",[2]="STIM only",[3]="DAQ and STIM"}
                es:add(tvb(1,1), "  EVENT_CHANNEL_TYPE = " .. (ect_names[_band(_brshift(ep,2),0x03)] or "?"))
                es:add(tvb(1,1), "  DAQ_EVENT_CONSISTENCY = " .. _band(_brshift(ep,6),0x03))
                sub:add(tvb(2,1), "MAX_DAQ_LIST = " .. tvb(2,1):uint())
                local name_len = tvb(3,1):uint()
                sub:add(tvb(3,1), "EVENT_CHANNEL_NAME_LENGTH = " .. name_len)
                sub:add(tvb(4,1), "EVENT_CHANNEL_TIME_CYCLE = " .. tvb(4,1):uint())
                sub:add(tvb(5,1), "EVENT_CHANNEL_TIME_UNIT = " .. (TIME_UNITS[tvb(5,1):uint()] or "?"))
                sub:add(tvb(6,1), "EVENT_CHANNEL_PRIORITY = " .. tvb(6,1):uint())
            end

        elseif last_cmd == 0xCE then            -- GET_PGM_PROCESSOR_INFO
            if len >= 4 then
                local pp = tvb(1,1):uint()
                local ps = sub:add(tvb(1,1), string.format("PGM_PROPERTIES = 0x%02X", pp))
                local cap = function(v)
                    if v == 0 then return "not supported"
                    elseif v == 1 then return "supported"
                    elseif v == 2 then return "required"
                    else return "reserved" end
                end
                ps:add(tvb(1,1), "  CLEAR_PGM_ACCESS_MODE = " .. _band(pp,0x03))
                ps:add(tvb(1,1), "  COMPRESSION_SUPPORTED = " .. cap(_band(_brshift(pp,2),0x03)))
                ps:add(tvb(1,1), "  ENCRYPTION_SUPPORTED = " .. cap(_band(_brshift(pp,4),0x03)))
                ps:add(tvb(1,1), "  NON_SEQ_PGM_SUPPORTED = " .. cap(_band(_brshift(pp,6),0x03)))
                sub:add(tvb(2,1), "MAX_SECTOR = " .. tvb(2,1):uint())
            end

        elseif last_cmd == 0xCD then            -- GET_SECTOR_INFO
            local sec_mode = conv_key and sector_info_mode_per_conv[conv_key] or 0
            if sec_mode == 0 or sec_mode == 1 then
                if len >= 8 then
                    sub:add(tvb(1,1), "CLEAR_SEQUENCE_NUMBER = " .. tvb(1,1):uint())
                    sub:add(tvb(2,1), "PROGRAM_SEQUENCE_NUMBER = " .. tvb(2,1):uint())
                    sub:add(tvb(3,1), "PROGRAMMING_METHOD = " .. tvb(3,1):uint())
                    if sec_mode == 0 then
                        sub:add(tvb(4,4), string.format("SECTOR_START_ADDRESS = 0x%08X", le32(tvb,4)))
                    else
                        sub:add(tvb(4,4), "SECTOR_LENGTH = " .. le32(tvb,4))
                    end
                end
            elseif sec_mode == 2 then
                if len >= 2 then
                    sub:add(tvb(1,1), "NAME_LENGTH = " .. tvb(1,1):uint())
                end
            else
                if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
            end

        elseif last_cmd == 0xC6 then            -- TIME_CORRELATION_PROPERTIES
            if len >= 8 then
                local sc = tvb(1,1):uint()
                local rfmt = _band(sc, 0x03)
                -- Update state: slave confirmed response format
                if conv_key then
                    response_fmt_per_conv[conv_key] = rfmt
                end
                local scs = sub:add_le(f.tc_slave_cfg, tvb(1,1))
                scs:add(tvb(1,1), string.format("  RESPONSE_FMT = %d (%s)", rfmt,
                    RESPONSE_FMT_NAMES[rfmt] or "?"))
                local daqts_names = {[0]="XCP_SLV_CLK",[1]="ECU_CLK"}
                scs:add(tvb(1,1), "  DAQ_TS_RELATION = " .. (daqts_names[_band(_brshift(sc,2),1)] or "?"))
                scs:add(tvb(1,1), "  TIME_SYNC_BRIDGE = " .. _band(_brshift(sc,3),0x03))
                local oc = tvb(2,1):uint()
                local ocs = sub:add_le(f.tc_obs_clocks, tvb(2,1))
                ocs:add(tvb(2,1), "  XCP_SLV_CLK = " .. _band(oc, 0x03))
                ocs:add(tvb(2,1), "  GRANDM_CLK = " .. _band(_brshift(oc,2), 0x03))
                ocs:add(tvb(2,1), "  ECU_CLK = " .. _band(_brshift(oc,4), 0x03))
                local ss = tvb(3,1):uint()
                local sss = sub:add_le(f.tc_sync_state, tvb(3,1))
                sss:add(tvb(3,1), "  SLV_CLK_SYNC_STATE = " .. _band(ss, 0x07))
                sss:add(tvb(3,1), "  GRANDM_CLK_SYNC_STATE = " .. _band(_brshift(ss,3), 0x01))
                sss:add(tvb(3,1), "  ECU_CLK_SYNC_STATE = " .. _band(_brshift(ss,4), 0x03))
                local ci = tvb(4,1):uint()
                local cis = sub:add_le(f.tc_clock_info_b, tvb(4,1))
                cis:add(tvb(4,1), "  SLV_CLK_INFO = " .. _band(ci, 0x01))
                cis:add(tvb(4,1), "  GRANDM_CLK_INFO = " .. _band(_brshift(ci,1), 0x01))
                cis:add(tvb(4,1), "  CLK_RELATION = " .. _band(_brshift(ci,2), 0x01))
                cis:add(tvb(4,1), "  ECU_CLK_INFO = " .. _band(_brshift(ci,3), 0x01))
                cis:add(tvb(4,1), "  ECU_GRANDM_CLK_INFO = " .. _band(_brshift(ci,4), 0x01))
                sub:add(tvb(5,1), "RESERVED")
                sub:add_le(f.tc_cluster_id, tvb(6,2))
            end

        elseif last_cmd == 0xDE then            -- START_STOP_DAQ_LIST
            if len >= 2 then sub:add_le(f.first_pid, tvb(1,1)) end

        elseif last_cmd == 0xD2 then            -- PROGRAM_START
            if len >= 7 then
                local cm = tvb(2,1):uint()
                local cms = sub:add(tvb(2,1), string.format("COMM_MODE_PGM = 0x%02X", cm))
                cms:add(tvb(2,1), "  SLAVE_BLOCK_MODE = " .. ((_band(cm,0x40)~=0) and "TRUE" or "FALSE"))
                cms:add(tvb(2,1), "  INTERLEAVED_MODE = " .. ((_band(cm,0x02)~=0) and "TRUE" or "FALSE"))
                cms:add(tvb(2,1), "  MASTER_BLOCK_MODE = " .. ((_band(cm,0x01)~=0) and "TRUE" or "FALSE"))
                sub:add(tvb(3,1), "MAX_CTO_PGM = " .. tvb(3,1):uint())
                sub:add(tvb(4,1), "MAX_BS_PGM = " .. tvb(4,1):uint())
                sub:add(tvb(5,1), "MIN_ST_PGM = " .. tvb(5,1):uint())
                sub:add(tvb(6,1), "QUEUE_SIZE_PGM = " .. tvb(6,1):uint())
            end

        elseif last_cmd == 0xDB then            -- READ_DAQ
            if len >= 8 then
                sub:add(tvb(1,1), "BIT_OFFSET = " .. tvb(1,1):uint())
                sub:add(tvb(2,1), "SIZE_OF_DAQ_ELEMENT = " .. tvb(2,1):uint())
                sub:add_le(f.addr_ext, tvb(3,1))
                sub:add_le(f.address,  tvb(4,4))
            end

        elseif last_cmd == 0xF2 then            -- TRANSPORT_LAYER_CMD response
            if last_sub == 0xFF then             -- GET_SLAVE_ID
                if len >= 4 and tvb(1,1):uint() == 0x58 and tvb(2,1):uint() == 0x43
                              and tvb(3,1):uint() == 0x50 then
                    sub:add(tvb(0,1), "  → GET_SLAVE_ID (CAN, echo)")
                    sub:add(tvb(1,3), "Echo = \"XCP\"")
                    if len >= 8 then
                        sub:add(tvb(4,4), string.format("CAN ID for CMD/STIM = 0x%08X", le32(tvb,4)))
                    end
                elseif len >= 4 and tvb(1,1):uint() == 0xA7 and tvb(2,1):uint() == 0xBC
                                 and tvb(3,1):uint() == 0xAF then
                    sub:add(tvb(0,1), "  → GET_SLAVE_ID (CAN, inverse echo)")
                    sub:add(tvb(1,3), "Inverse Echo = 0xA7 0xBC 0xAF")
                    if len >= 8 then
                        sub:add(tvb(4,4), string.format("CAN ID for CMD/STIM = 0x%08X", le32(tvb,4)))
                    end
                elseif len >= 24 then
                    sub:add(tvb(0,1), "  → GET_SLAVE_ID (ETH)")
                    sub:add(tvb(0,4), string.format("Slave IP = %d.%d.%d.%d",
                        tvb(0,1):uint(), tvb(1,1):uint(), tvb(2,1):uint(), tvb(3,1):uint()))
                    if len >= 20 then
                        sub:add(tvb(16,2), "Slave Port = " .. le16(tvb,16))
                        local st = tvb(18,1):uint()
                        local proto_val = _band(st, 0x03)
                        local proto_name = ({[0]="TCP only",[1]="UDP only",[2]="both",[3]="reserved"})[proto_val]
                        local sts = sub:add(tvb(18,1), string.format("STATUS = 0x%02X", st))
                        sts:add(tvb(18,1), "  IP_TRANSPORT_PROTOCOL = " .. proto_val .. " (" .. (proto_name or "?") .. ")")
                        sts:add(tvb(18,1), "  IP_VERSION = " .. ((_band(st,0x04)~=0) and "reserved" or "IPv4"))
                        sts:add(tvb(18,1), "  SLV_AVAILABILITY = " .. ((_band(st,0x08)~=0) and "in use" or "free"))
                        sts:add(tvb(18,1), "  SLV_ID_EXT_SUPPORTED = " .. ((_band(st,0x10)~=0) and "yes" or "no"))
                        sub:add(tvb(19,1), string.format("RESOURCE = 0x%02X", tvb(19,1):uint()))
                        if len >= 24 then
                            sub:add(tvb(20,4), "Identification Length = " .. le32(tvb,20))
                        end
                    end
                else
                    if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
                end

            elseif last_sub == 0xFE then         -- GET_DAQ_ID (CAN)
                if len >= 2 then
                    sub:add(tvb(1,1), "CAN_ID_FIXED = " .. tvb(1,1):uint() ..
                        " (" .. (tvb(1,1):uint() == 0 and "configurable" or "fixed") .. ")")
                end
                if len >= 8 then
                    sub:add(tvb(4,4), string.format("CAN Identifier = 0x%08X", le32(tvb,4)))
                end

            elseif last_sub == 0xFD then
                if len >= 2 and tvb(1,1):uint() == 0xFD then -- GET_SLAVE_ID_EXTENDED (ETH)
                    sub:add(tvb(0,1), "  → GET_SLAVE_ID_EXTENDED (ETH)")
                    sub:add(tvb(1,1), "Sub-Command = 0xFD")
                    if len >= 6 then
                        sub:add(tvb(2,4), string.format("Slave IP = %d.%d.%d.%d",
                            tvb(2,1):uint(), tvb(3,1):uint(), tvb(4,1):uint(), tvb(5,1):uint()))
                    end
                    if len >= 22 then
                        sub:add(tvb(18,2), "Slave Port = " .. le16(tvb,18))
                        local st = tvb(20,1):uint()
                        local proto_val = _band(st, 0x03)
                        local proto_name = ({[0]="TCP only",[1]="UDP only",[2]="both",[3]="reserved"})[proto_val]
                        local sts = sub:add(tvb(20,1), string.format("STATUS = 0x%02X", st))
                        sts:add(tvb(20,1), "  IP_TRANSPORT_PROTOCOL = " .. proto_val .. " (" .. (proto_name or "?") .. ")")
                        sts:add(tvb(20,1), "  IP_VERSION = " .. ((_band(st,0x04)~=0) and "reserved" or "IPv4"))
                        sts:add(tvb(20,1), "  SLV_AVAILABILITY = " .. ((_band(st,0x08)~=0) and "in use" or "free"))
                        sub:add(tvb(21,1), string.format("RESOURCE = 0x%02X", tvb(21,1):uint()))
                        if len >= 26 then
                            sub:add(tvb(22,4), "Identification Length = " .. le32(tvb,22))
                        end
                    end
                else                              -- SET_DAQ_ID (CAN) — basic response
                    if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
                end

            elseif last_sub == 0xFC then
                if len >= 2 and tvb(1,1):uint() == 0xFC then -- SET_SLAVE_IP_ADDRESS (ETH)
                    sub:add(tvb(0,1), "  → SET_SLAVE_IP_ADDRESS (ETH)")
                    sub:add(tvb(1,1), "Sub-Command = 0xFC")
                    if len >= 3 then
                        local status_val = tvb(2,1):uint()
                        sub:add(tvb(2,1), "Status = " .. status_val .. " (" ..
                            (status_val == 0 and "IP valid" or
                             status_val == 1 and "activating" or
                             status_val == 2 and "manual action needed" or "unknown") .. ")")
                    end
                    if len >= 9 then
                        sub:add(tvb(3,6), string.format("MAC Address = %02x:%02x:%02x:%02x:%02x:%02x",
                            tvb(3,1):uint(), tvb(4,1):uint(), tvb(5,1):uint(),
                            tvb(6,1):uint(), tvb(7,1):uint(), tvb(8,1):uint()))
                    end
                else
                    if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
                end

            else
                if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
            end

        elseif last_cmd == 0xC0 then            -- LEVEL1_CMD response
            if last_sub == 0x00 then            -- GET_VERSION
                if len >= 6 then
                    sub:add(tvb(2,1), "Protocol Layer Major = " .. tvb(2,1):uint())
                    sub:add(tvb(3,1), "Protocol Layer Minor = " .. tvb(3,1):uint())
                    sub:add(tvb(4,1), "Transport Layer Major = " .. tvb(4,1):uint())
                    sub:add(tvb(5,1), "Transport Layer Minor = " .. tvb(5,1):uint())
                end
            elseif last_sub == 0x02 then        -- GET_DAQ_PACKED_MODE
                if len >= 3 then
                    local dpm = tvb(2,1):uint()
                    sub:add_le(f.dpm_mode, tvb(2,1))
                    if (dpm == 1 or dpm == 2) and len >= 7 then
                        local tsm = tvb(3,1):uint()
                        local tss = sub:add_le(f.dpm_ts_mode, tvb(3,1))
                        tss:add(tvb(3,1), "  PTSM = " .. _band(tsm,0x03) .. " (" ..
                            (({[0]="last sample",[1]="first sample"})[_band(tsm,0x03)] or "reserved") .. ")")
                        sub:add_le(f.dpm_sample_count, tvb(4,2))
                    end
                end
            else
                if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
            end

        elseif last_cmd == 0xC5 then            -- DTO_CTR_PROPERTIES
            if len >= 5 then
                local pp = tvb(1,1):uint()
                local ps = sub:add(tvb(1,1), string.format("PROPERTIES = 0x%02X", pp))
                ps:add(tvb(1,1), "  RELATED_EVENT_FIXED = "    .. _band(pp,0x01))
                ps:add(tvb(1,1), "  DAQ_MODE_FIXED = "         .. _band(_brshift(pp,1),0x01))
                ps:add(tvb(1,1), "  STIM_MODE_FIXED = "        .. _band(_brshift(pp,2),0x01))
                ps:add(tvb(1,1), "  RELATED_EVENT_PRESENT = "  .. _band(_brshift(pp,3),0x01))
                ps:add(tvb(1,1), "  DAQ_MODE_PRESENT = "       .. _band(_brshift(pp,4),0x01))
                ps:add(tvb(1,1), "  STIM_MODE_PRESENT = "      .. _band(_brshift(pp,5),0x01))
                ps:add(tvb(1,1), "  STIM_CTR_CPY_PRESENT = "   .. _band(_brshift(pp,6),0x01))
                ps:add(tvb(1,1), "  EVT_CTR_PRESENT = "        .. _band(_brshift(pp,7),0x01))
                sub:add(tvb(2,2), "Current Related Event Channel = " .. le16(tvb,2))
                local mode = tvb(4,1):uint()
                local mds = sub:add(tvb(4,1), string.format("MODE = 0x%02X", mode))
                mds:add(tvb(4,1), "  DAQ_MODE = "  .. _band(mode,0x01) .. " (" ..
                    ((_band(mode,0x01)==0) and "INSERT_COUNTER" or "INSERT_STIM_COUNTER_COPY") .. ")")
                mds:add(tvb(4,1), "  STIM_MODE = " .. _band(_brshift(mode,1),0x01) .. " (" ..
                    ((_band(_brshift(mode,1),0x01)==0) and "DO_NOT_CHECK_COUNTER" or "CHECK_COUNTER") .. ")")
            end

        else
            if len > 1 then sub:add_le(f.remainder, tvb(1, len-1)) end
        end
        return "← OK (" .. cmd_name .. ")"

    elseif code == 0xFE then                    -- Error
        if len >= 2 then
            tree:add_le(f.err_code, tvb(1,1))
        end
        local err = ERR_NAMES[len >= 2 and tvb(1,1):uint() or nil]
                    or string.format("0x%02X", len >= 2 and tvb(1,1):uint() or 0)
        return "← ERROR: " .. err

    elseif code == 0xFD then                    -- Event packet
        if len < 2 then return "← EVENT" end
        local ev_code = tvb(1,1):uint()
        local ev_name = EV_NAMES[ev_code] or string.format("EV_0x%02X", ev_code)
        tree:add_le(f.ev_code, tvb(1,1))

        if ev_code == 0x00 then                 -- EV_RESUME_MODE
            if len >= 4 then tree:add(tvb(2,2), "Session Config ID = " .. le16(tvb,2)) end
            if len >= 8 then tree:add_le(f.timestamp, tvb(4,4)) end

        elseif ev_code == 0x08 then             -- EV_TIME_SYNC
            local rfmt = (conv_key and response_fmt_per_conv[conv_key]) or 0
            local mcto = (conv_key and max_cto_per_conv[conv_key]) or 255
            if rfmt == 0 or mcto == 8 then
                -- Legacy / MAX_CTO=8 extended: bytes 2-3 info, bytes 4-7 timestamp
                if len >= 8 then
                    if rfmt >= 1 then            -- MAX_CTO=8 extended
                        tree:add_le(f.tc_trigger_info, tvb(2,1))
                        tree:add_le(f.tc_counter,      tvb(3,1))
                    end
                    tree:add_le(f.timestamp, tvb(4,4))
                end
            else
                -- Full extended format (MAX_CTO > 8, response_fmt >= 1)
                if len >= 4 then
                    local ti = tvb(2,1):uint()
                    local tis = tree:add_le(f.tc_trigger_info, tvb(2,1))
                    tis:add(tvb(2,1), "  TRIGGER_INITIATOR = " ..
                        (TRIGGER_INITIATOR_NAMES[_band(ti,0x07)] or "?"))
                    tis:add(tvb(2,1), "  TIME_OF_TS_SAMPLING = " ..
                        (TIME_OF_TS_SAMPLING_NAMES[_band(_brshift(ti,3),0x03)] or "?"))
                    tree:add_le(f.tc_payload_fmt, tvb(3,1))
                    dissect_ts_payload(tvb, tree, 4, tvb(3,1):uint())
                end
            end

        elseif ev_code == 0x09 then             -- EV_STIM_TIMEOUT (XCP 1.5)
            if len >= 6 then
                local it = tvb(2,1):uint()
                local ft = tvb(3,1):uint()
                local it_names = {[0]="Event channel number", [1]="DAQ list number"}
                local ft_names = {[0]="Timeout", [1]="DTO CTR check failed"}
                tree:add(tvb(2,1), "Info Type: "    .. (it_names[it] or string.format("0x%02X", it)))
                tree:add(tvb(3,1), "Failure Type: " .. (ft_names[ft] or
                         (ft <= 127 and "reserved" or "user defined")))
                tree:add_le(f.stim_number, tvb(4,2))
            end

        elseif ev_code == 0x0C then             -- EV_ECU_STATE_CHANGE (XCP 1.5)
            if len >= 3 then
                tree:add_le(f.ecu_state_nr, tvb(2,1))
            end
        end

        return "← EVENT: " .. ev_name

    elseif code == 0xFC then                    -- Service request
        if len > 1 then tree:add_le(f.remainder, tvb(1, len-1)) end
        return "← SERVICE_REQUEST"

    else                                        -- DTO
        tree:add(tvb(0,1), string.format("DTO (PID = 0x%02X / ODT %d)", code, code))
        if len > 1 then tree:add_le(f.data_bytes, tvb(1, len-1)) end
        return string.format("← DTO pid=0x%02X", code)
    end

    return "← RESPONSE"
end

-- ── Main dissector entry point ────────────────────────────────────────────────
local function dissect_xcp_payload(tvb, pinfo, tree, is_cmd)
    pinfo.cols.protocol:set("XCP")

    local conv_key = tostring(pinfo.src) .. ":" .. pinfo.src_port
                     .. "->" .. tostring(pinfo.dst) .. ":" .. pinfo.dst_port

    local summary
    if is_cmd then
        summary = dissect_cmd(tvb, pinfo, tree)
        local code = tvb(0,1):uint()
        last_cmd_per_conv[conv_key] = code
        -- For Level-1 commands, also track sub-command for response correlation
        if (code == 0xC0 or code == 0xF2) and tvb:len() >= 2 then
            last_sub_per_conv[conv_key] = tvb(1,1):uint()
        else
            last_sub_per_conv[conv_key] = nil
        end
        -- Store GET_SEGMENT_INFO request mode for response correlation
        if code == 0xE8 and tvb:len() >= 5 then
            local slave_key = tostring(pinfo.dst) .. ":" .. pinfo.dst_port
                              .. "->" .. tostring(pinfo.src) .. ":" .. pinfo.src_port
            seg_info_mode_per_conv[slave_key]    = tvb(1,1):uint()
            seg_info_seginfo_per_conv[slave_key] = tvb(3,1):uint()
        end
        -- Store GET_SECTOR_INFO request mode
        if code == 0xCD and tvb:len() >= 2 then
            local slave_key = tostring(pinfo.dst) .. ":" .. pinfo.dst_port
                              .. "->" .. tostring(pinfo.src) .. ":" .. pinfo.src_port
            sector_info_mode_per_conv[slave_key] = tvb(1,1):uint()
        end
        -- SET_MTA changes the slave's MTA → cancel pending ID-string upload
        if code == 0xF6 then
            local slave_key = tostring(pinfo.dst) .. ":" .. pinfo.dst_port
                              .. "->" .. tostring(pinfo.src) .. ":" .. pinfo.src_port
            upload_string_per_conv[slave_key] = nil
        end
    else
        local reverse_key = tostring(pinfo.dst) .. ":" .. pinfo.dst_port
                            .. "->" .. tostring(pinfo.src) .. ":" .. pinfo.src_port
        local last_cmd = last_cmd_per_conv[reverse_key]
        local last_sub = last_sub_per_conv[reverse_key]
        summary = dissect_resp(tvb, pinfo, tree, last_cmd, conv_key, last_sub)
    end

    pinfo.cols.info:set(summary or "XCP")
end

-- ── XCP on Ethernet dissector (strips 4-byte transport header) ───────────────
function xcp_proto.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len < 1 then return 0 end

    local xcp_tree = tree:add(xcp_proto, tvb())
    local offset = 0

    -- Optional XCP/ETH transport header: LEN[2] + CTR[2]
    if xcp_proto.prefs.eth_header and len >= 4 then
        local sub = xcp_tree:add("XCP/ETH Transport Header")
        sub:add_le(f.eth_len, tvb(0, 2))
        sub:add_le(f.eth_ctr, tvb(2, 2))
        offset = 4
    end

    if len <= offset then return offset end
    local payload_tvb = tvb(offset):tvb()

    -- Direction heuristic for ETH: we use the UDP/TCP port direction.
    -- XCP master connects TO the slave's port; so if dst_port == configured port
    -- it's a CMD, if src_port == configured port it's a RESP.
    -- Exception: multicast port 5557 — all traffic is CMDs (master → multicast group).
    local is_cmd = (pinfo.dst_port == xcp_proto.prefs.udp_port
                    or pinfo.dst_port == xcp_proto.prefs.tcp_port
                    or pinfo.dst_port == xcp_proto.prefs.multicast_port)

    dissect_xcp_payload(payload_tvb, pinfo, xcp_tree, is_cmd)
    return len
end

-- ── XCP on CAN heuristic dissector ───────────────────────────────────────────
local xcp_can_proto = Proto("xcp_can", "XCP on CAN")

function xcp_can_proto.dissector(tvb, pinfo, tree)
    if tvb:len() < 1 then return false end

    -- Determine direction from CAN ID (read from parent CAN dissector)
    local can_id_val = can_id_field()
    local can_id = can_id_val and can_id_val.value or nil

    if can_id == nil then return false end

    local master = xcp_proto.prefs.master_id
    local slave  = xcp_proto.prefs.slave_id
    local is_cmd

    if can_id == master then
        is_cmd = true
    elseif can_id == slave then
        is_cmd = false
    else
        return false  -- not our traffic
    end

    pinfo.cols.protocol:set("XCP")
    local xcp_tree = tree:add(xcp_proto, tvb())
    dissect_xcp_payload(tvb, pinfo, xcp_tree, is_cmd)
    return true
end

-- ── Registration ─────────────────────────────────────────────────────────────
-- XCP on UDP
local udp_table = DissectorTable.get("udp.port")
udp_table:add(17725, xcp_proto)

-- XCP on TCP
local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(17725, xcp_proto)

-- XCP on CAN — register as heuristic dissector
-- The "can_canfd" heuristic table is available in Wireshark ≥ 3.4
local ok, err = pcall(function()
    xcp_can_proto:register_heuristic("can_canfd", xcp_can_proto.dissector)
end)
if not ok then
    -- Older Wireshark: try the "can" heuristic table
    pcall(function()
        xcp_can_proto:register_heuristic("can", xcp_can_proto.dissector)
    end)
end

-- Allow user to force-apply via Decode As on any UDP/TCP port
udp_table:add_for_decode_as(xcp_proto)
tcp_table:add_for_decode_as(xcp_proto)

-- XCP multicast responses arrive on port 5557 (GET_DAQ_CLOCK_MULTICAST)
udp_table:add(5557, xcp_proto)
