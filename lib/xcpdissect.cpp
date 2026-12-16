/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause) */
/*
 * xcpdissect.cpp — XCP frame dissection library (C++17)
 *
 * Copyright (c) 2026 Christoph Schueler
 * All rights reserved.
 *
 * Ported from xcpdissect.c (C99) to C++17.
 * All I/O dependency removed: dissection results are returned as std::string.
 */

#include "xcpdissect.hpp"

#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>

namespace xcp {

/* --------------------------------------------------------------------------
 * Internal string-formatting helpers
 * -------------------------------------------------------------------------- */

/** printf-style helper that returns a std::string. */
static std::string sfmt(const char* fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return buf;
}

/* Byte / word / dword accessors for ByteView */
static inline uint8_t  b8 (ByteView v, std::size_t i) { return v[i]; }
static inline uint16_t b16(ByteView v, std::size_t i) {
    return static_cast<uint16_t>(v[i]) |
           (static_cast<uint16_t>(v[i + 1]) << 8);
}
static inline uint32_t b32(ByteView v, std::size_t i) {
    return static_cast<uint32_t>(b16(v, i)) |
           (static_cast<uint32_t>(b16(v, i + 2)) << 16);
}
static inline uint64_t b64(ByteView v, std::size_t i) {
    return static_cast<uint64_t>(b32(v, i)) |
           (static_cast<uint64_t>(b32(v, i + 4)) << 32);
}
static inline const char* tf(bool b) { return b ? "TRUE" : "FALSE"; }

/* --------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------- */

std::string Dissector::dissect(ByteView payload, Direction direction,
                                bool include_dtos)
{
    if (payload.empty()) return {};

    if (direction == Direction::COMMAND)
        return dissect_command(payload);
    else
        return dissect_response(payload, include_dtos);
}

/* --------------------------------------------------------------------------
 * Static helpers
 * -------------------------------------------------------------------------- */

std::string Dissector::hexdump(ByteView data)
{
    if (data.empty()) return {};
    std::string r = "[ ";
    for (std::size_t i = 0; i < data.size; ++i)
        r += sfmt("%02X ", data[i]);
    r += "]";
    return r;
}

std::string Dissector::fmt_resources(uint8_t res, uint8_t variant)
{
    std::string r = sfmt("%s = { ", variant == 0 ? "resources" : "protected");
    if (res & 0x01) r += "CAL_PAG ";
    if (res & 0x04) r += "DAQ ";
    if (res & 0x08) r += "STIM ";
    if (res & 0x10) r += "PGM ";
    if (res & 0x20) r += "DBG";
    r += "}";
    return r;
}

std::string Dissector::fmt_comm_mode_basic(uint8_t mode)
{
    std::string r = "commModeBasic = {byteOrder = ";
    r += (mode & 0x01) ? "MOTOROLA" : "INTEL";
    r += ", AG = ";
    const uint8_t ag = static_cast<uint8_t>((mode >> 1) & 0x03);
    if      (ag == 1) r += "WORD";
    else if (ag == 2) r += "DWORD";
    else if (ag == 3) r += "RESERVED";
    else              r += "BYTE";
    r += sfmt(", slaveBlockMode = %s", tf(mode & 0x40));
    r += sfmt(", optional = %s}",      tf(mode & 0x80));
    return r;
}

std::string Dissector::fmt_session_status(uint8_t status)
{
    std::string r = "sessionStatus = {";
    r += sfmt("storeCalReq   = %s, ", (status & 0x01) ? "SET" : "RESET");
	r += sfmt("calPagCfgLost = %s, ", (status & 0x02) ? "SET" : "RESET");
    r += sfmt("storeDaqReq   = %s, ", (status & 0x04) ? "SET" : "RESET");
    r += sfmt("clearDaqReq   = %s, ", (status & 0x08) ? "SET" : "RESET");
    r += sfmt("daqCfgLost    = %s, ", (status & 0x10) ? "SET" : "RESET");
	r += sfmt("daqRunning    = %s, ", (status & 0x40) ? "SET" : "RESET");
    r += sfmt("resume        = %s}",  (status & 0x80) ? "SET" : "RESET");
    return r;
}

std::string Dissector::fmt_set_cal_page_mode(uint8_t mode)
{
    std::string r = "mode = {";
    if (mode & 0x80) r += " ALL";
    if (mode & 0x02) r += " XCP";
    if (mode & 0x01) r += " ECU";
    r += " }";
    return r;
}

std::string Dissector::fmt_checksum_method(uint8_t meth)
{
    const char* name = nullptr;
    switch (meth) {
        case 0x01: name = "XCP_ADD_11";      break;
        case 0x02: name = "XCP_ADD_12";      break;
        case 0x03: name = "XCP_ADD_14";      break;
        case 0x04: name = "XCP_ADD_22";      break;
        case 0x05: name = "XCP_ADD_24";      break;
        case 0x06: name = "XCP_ADD_44";      break;
        case 0x07: name = "XCP_CRC_16";      break;
        case 0x08: name = "XCP_CRC_16_CITT"; break;
        case 0x09: name = "XCP_CRC_32";      break;
        case 0xff: name = "USER_DEFINED";    break;
        default:   break;
    }
    return name ? sfmt("checksumMethod = { %s }", name)
                : sfmt("checksumMethod = { %u }", meth);
}

std::string Dissector::fmt_pag_processor_info(uint8_t props)
{
    std::string r = "properties = { ";
    if (props & 0x01) r += "FREEZE_SUPPORTED";
    r += " }";
    return r;
}

std::string Dissector::fmt_page_info(uint8_t props)
{
    std::string r = "properties = { ecuAccessType = ";
    switch (props & 3) {
        case 0: r += "\"ECU access not allowed\""; break;
        case 1: r += "\"without XCP only\"";       break;
        case 2: r += "\"with XCP only\"";          break;
        case 3:                                     break;
    }
    r += ", xcpReadAccessType = ";
    switch (props & 12) {
        case 0: r += "\"XCP READ access not allowed\""; break;
        case 4: r += "\"without ECU only\"";            break;
        case 8: r += "\"with ECU only\"";               break;
        default:                                         break;
    }
    r += ", xcpWriteAccessType = ";
    switch (props & 48) {
        case 0:  r += "\"XCP WRITE access not allowed\""; break;
        case 16: r += "\"without ECU only\"";             break;
        case 32: r += "\"with ECU only\"";                break;
        default:                                           break;
    }
    r += " }";
    return r;
}

std::string Dissector::fmt_segment_mode(uint8_t mode)
{
    return sfmt("segmentMode = { freeze = %s }",
                (mode & 0x01) ? "ENABLE" : "DISABLE");
}

std::string Dissector::fmt_daq_list_mode(uint8_t mode)
{
    std::string r = " mode = { ";
    if (mode & 0x01) r += " ALTERNATING";
    if (mode & 0x02) r += " DIRECTION";
    if (mode & 0x10) r += " TIMESTAMP";
    if (mode & 0x20) r += " PID_OFF";
    return r;
}

std::string Dissector::fmt_daq_properties(uint8_t props)
{
    std::string r = "daqProperties = {";
    r += sfmt("daqConfigType = %s",        (props & 0x01) ? "DYNAMIC" : "STATIC");
    r += sfmt(", prescalerSupported = %s", tf(props & 0x02));
    r += sfmt(", resumeSupported = %s",    tf(props & 0x04));
    r += sfmt(", bitStimSupported = %s",   tf(props & 0x08));
    r += sfmt(", timestampSupported = %s", tf(props & 0x10));
    r += sfmt(", pidOffSupported = %s",    tf(props & 0x20));
    r += ", overloadIndicationType = ";
    switch ((props & 0xC0) >> 6) {
        case 0: r += "\"no overload indication\"";              break;
        case 1: r += "\"overload indication in MSB of PID\"";  break;
        case 2: r += "\"overload indication by Event Packet\""; break;
        case 3: r += "\"not allowed\"";                         break;
    }
    r += "}";
    return r;
}

std::string Dissector::fmt_daq_key_byte(uint8_t key)
{
    std::string r = "keyByte = {optimisationType = ";
    switch (key & 0x0F) {
        case 0: r += "OM_DEFAULT";          break;
        case 1: r += "OM_ODT_TYPE_16";      break;
        case 2: r += "OM_ODT_TYPE_32";      break;
        case 3: r += "OM_ODT_TYPE_64";      break;
        case 4: r += "OM_ODT_TYPE_ALIGNMENT"; break;
        case 5: r += "OM_MAX_ENTRY_SIZE";   break;
        default: r += "\"INVALID\"";        break;
    }
    r += ", addressExtensionType = ";
    switch ((key & 0x30) >> 4) {
        case 0: r += "\"address extension can be different within one and the same ODT\""; break;
        case 1: r += "\"address extension to be the same for all entries within one ODT\""; break;
        case 2: r += "\"Not allowed\""; break;
        case 3: r += "\"address extension to be the same for all entries within one DAQ\""; break;
    }
    r += ", identificationFieldType = ";
    switch ((key & 0xC0) >> 6) {
        case 0: r += "\"Absolute ODT number\""; break;
        case 1: r += "\"Relative ODT number, absolute DAQ list number (BYTE)\""; break;
        case 2: r += "\"Relative ODT number, absolute DAQ list number (WORD)\""; break;
        case 3: r += "\"Relative ODT number, absolute DAQ list number (WORD, aligned)\""; break;
    }
    r += "}";
    return r;
}

std::string Dissector::fmt_daq_timestamp_mode(uint8_t mode)
{
    std::string r = "timestampMode = {size = ";
    switch (mode & 0x07) {
        case 0: r += "\"no timestamp\""; break;
        case 1: r += "1";               break;
        case 2: r += "2";               break;
        case 3: r += "\"not allowed\""; break;
        case 4: r += "4";               break;
        default: r += "\"INVALID\"";    break;
    }
    r += ", unit = ";
    switch ((mode & 0xF0) >> 4) {
        case 0:  r += "1ns";         break;
        case 1:  r += "10ns";        break;
        case 2:  r += "100ns";       break;
        case 3:  r += "1us";         break;
        case 4:  r += "10us";        break;
        case 5:  r += "100us";       break;
        case 6:  r += "1ms";         break;
        case 7:  r += "10ms";        break;
        case 8:  r += "100ms";       break;
        case 9:  r += "1s";          break;
        case 10: r += "1ps";         break;
        case 11: r += "10ps";        break;
        case 12: r += "100ps";       break;
        default: r += "\"INVALID\""; break;
    }
    r += sfmt(", fixed = %s}", tf(mode & 0x08));
    return r;
}

std::string Dissector::fmt_daq_get_list_mode(uint8_t mode)
{
    std::string r = "mode = {";
    r += sfmt("resume = \"%s\"", (mode & 0x80)
        ? "list is part of a RESUME configuration"
        : "list is NOT part of a RESUME configuration");
    r += sfmt(", running = \"%s\"", (mode & 0x40)
        ? "DAQ list is active" : "DAQ list is inactive");
    r += sfmt(", packetIdentifierTransmitted = %s", tf(!(mode & 0x20)));
    r += sfmt(", timestamp = %s", tf(mode & 0x10));
    r += sfmt(", direction = %s", (mode & 0x02) ? "STIM" : "DAQ");
    r += sfmt(", selected = %s }", tf(mode & 0x01));
    return r;
}

std::string Dissector::fmt_daq_event_properties(uint8_t props)
{
    std::string r = "eventProperties = {eventChannelType = ";
    switch ((props & 0x0C) >> 2) {
        case 0: r += "\"not allowed\"";              break;
        case 1: r += "\"DIRECTION = DAQ only\"";    break;
        case 2: r += "\"DIRECTION = STIM only\"";   break;
        case 3: r += "\"DIRECTION DAQ and STIM\"";  break;
    }
    r += ", consistency = ";
    switch ((props & 0xC0) >> 6) {
        case 0: r += "\"ODT level consistency\"";          break;
        case 1: r += "\"DAQ list level consistency\"";     break;
        case 2: r += "\"Event Channel level consistency\""; break;
        default: break;
    }
    r += " }";
    return r;
}

std::string Dissector::fmt_event_channel_time_unit(uint8_t unit)
{
    const char* units[] = {
        "1ns","10ns","100ns","1us","10us","100us",
        "1ms","10ms","100ms","1s","1ps","10ps","100ps"
    };
    return sfmt("unit = %s", unit < 13 ? units[unit] : "\"INVALID\"");
}

std::string Dissector::fmt_daq_list_properties(uint8_t props)
{
    std::string r = "properties = {";
    r += sfmt("configurationType = %s",     (props & 0x01) ? "PREDEFINED" : "CHANGEABLE");
    r += sfmt(", eventChannelAssignment = %s", (props & 0x02) ? "FIXED" : "CHANGEABLE");
    r += ", daqListType = ";
    switch ((props & 0x0C) >> 2) {
        case 0: r += "\"Not allowed\"";            break;
        case 1: r += "\"DIRECTION = DAQ only\"";  break;
        case 2: r += "\"DIRECTION = STIM only\""; break;
        case 3: r += "\"DIRECTION DAQ or STIM\""; break;
    }
    r += "}";
    return r;
}

std::string Dissector::fmt_pgm_comm_mode(uint8_t mode)
{
    return sfmt("mode = {interleavedMode = %s, masterBlockmode = %s, slaveBlockmode = %s}",
                tf(mode & 0x02), tf(mode & 0x01), tf(mode & 0x40));
}

std::string Dissector::fmt_pgm_properties(uint8_t props)
{
    std::string r = "properties = {clearProgrammingMode = ";
    switch (props & 0x03) {
        case 0: r += "\"Not allowed\"";             break;
        case 1: r += "\"Only ABSOLUTE\"";           break;
        case 2: r += "\"Only FUNCTIONAL\"";         break;
        case 3: r += "\"ABSOLUTE and FUNCTIONAL\""; break;
    }
    auto cap = [](uint8_t v) -> const char* {
        switch (v) {
            case 0: return "\"not supported\"";
            case 1: return "\"supported\"";
            default: return "\"supported and required\"";
        }
    };
    r += sfmt(", compression = %s",               cap((props >> 2) & 3));
    r += sfmt(", encryption = %s",                cap((props >> 4) & 3));
    r += sfmt(", nonSequentialProgramming = %s}", cap((props >> 6) & 3));
    return r;
}

std::string Dissector::fmt_tc_slave_config(uint8_t sc)
{
    static const char* rfmt_names[] = {"LEGACY","EXT_RESTRICTED","EXT_ALL","RESERVED"};
    return sfmt("slaveConfig = {responseFmt = %s, daqTsRelation = %s"
                ", timeSyncBridge = %u}",
                rfmt_names[sc & 0x03],
                (sc >> 2) & 1 ? "ECU_CLK" : "XCP_SLV_CLK",
                (sc >> 3) & 0x03);
}

std::string Dissector::fmt_observable_clocks(uint8_t oc)
{
    return sfmt("observableClocks = {xcpSlvClk = %u, grandmClk = %u, ecuClk = %u}",
                oc & 0x03, (oc >> 2) & 0x03, (oc >> 4) & 0x03);
}

std::string Dissector::fmt_tc_sync_state(uint8_t ss)
{
    return sfmt("syncState = {slvClk = %u, grandmClk = %u, ecuClk = %u}",
                ss & 0x07, (ss >> 3) & 0x01, (ss >> 4) & 0x03);
}

std::string Dissector::fmt_tc_clock_info(uint8_t ci)
{
    return sfmt("clockInfo = {slvClk = %u, grandmClk = %u, clkRelation = %u"
                ", ecuClk = %u, ecuGrandmClk = %u}",
                ci & 1, (ci>>1)&1, (ci>>2)&1, (ci>>3)&1, (ci>>4)&1);
}

std::string Dissector::fmt_trigger_info(uint8_t ti)
{
    static const char* trig[] = {
        "HW_TRIGGER","XCP_INDEP_TIME_SYNC","GET_DAQ_CLOCK_MULTICAST",
        "GET_DAQ_CLOCK_MULTICAST_BRIDGE","SYNC_STATE_CHANGE",
        "LEAP_SECOND","ECU_RESET","RESERVED"
    };
    static const char* tots[] = {"CMD_PROCESSOR","LOW_JITTER_IRQ","ON_TX","ON_RX"};
    return sfmt("triggerInfo = {triggerInitiator = %s, timeOfTsSampling = %s}",
                trig[ti & 0x07], tots[(ti >> 3) & 0x03]);
}

std::string Dissector::fmt_time_sync_payload(ByteView payload, std::size_t offset, uint8_t payload_fmt)
{
    std::string r;
    const uint8_t fmt_slv  = static_cast<uint8_t>(payload_fmt & 0x03);
    const uint8_t fmt_gm   = static_cast<uint8_t>((payload_fmt >> 2) & 0x03);
    const uint8_t fmt_ecu  = static_cast<uint8_t>((payload_fmt >> 4) & 0x03);
    const bool    has_clus = (payload_fmt & 0x40) != 0;
    std::size_t pos = offset;

    auto add_ts = [&](const char* label, uint8_t fmt) {
        if (fmt == 1 && pos + 4 <= payload.size) {
            r += sfmt(", %s = %u (DWORD)", label, b32(payload, pos)); pos += 4;
        } else if (fmt == 2 && pos + 8 <= payload.size) {
            r += sfmt(", %s = %llu (DLONG)", label, (unsigned long long)b64(payload, pos)); pos += 8;
        }
    };
    add_ts("tsXcpSlv", fmt_slv);
    add_ts("tsGrandm",  fmt_gm);
    add_ts("tsEcu",     fmt_ecu);

    if (has_clus && pos + 3 <= payload.size) {
        r += sfmt(", clusterId = %u, counter = %u", b16(payload, pos), b8(payload, pos + 2));
        pos += 3;
    }
    if (pos < payload.size) {
        r += sfmt(", syncState = %u", b8(payload, pos));
    }
    return r;
}

std::string Dissector::fmt_dto_ctr_properties(uint8_t pp)
{
    return sfmt("properties = {relatedEvtFixed = %u, daqModeFixed = %u, stimModeFixed = %u"
                ", relatedEvtPresent = %u, daqModePresent = %u, stimModePresent = %u"
                ", stimCtrCpyPresent = %u, evtCtrPresent = %u}",
                pp&1,(pp>>1)&1,(pp>>2)&1,(pp>>3)&1,(pp>>4)&1,(pp>>5)&1,(pp>>6)&1,(pp>>7)&1);
}

std::string Dissector::fmt_dpm_mode(uint8_t mode)
{
    switch (mode) {
        case 0: return "DAQ_PACKED_MODE = NO_PACKING";
        case 1: return "DAQ_PACKED_MODE = ELEMENT_GROUPED";
        case 2: return "DAQ_PACKED_MODE = EVENT_GROUPED";
        default: return sfmt("DAQ_PACKED_MODE = 0x%02x", mode);
    }
}

std::string Dissector::fmt_event(ByteView payload)
{
    const uint8_t event_id      = b8 (payload, 1);
    const uint16_t session_id   = b16(payload, 2);
    const uint32_t timestamp    = b32(payload, 4);
    const uint8_t  event_type   = b8 (payload, 2);
    const uint16_t event_channel = b16(payload, 4);

    std::string r = "EVENT(id = ";
    std::size_t idx = 2;

    switch (event_id) {
        case 0x00: /* EV_RESUME_MODE */
            r += sfmt("EV_RESUME_MODE, sessionConfigurationId = %u, timestamp = %u",
                       session_id, timestamp);
            idx = 8;
            break;
        case 0x01: r += "EV_CLEAR_DAQ";         break;
        case 0x02: r += "EV_STORE_DAQ";         break;
        case 0x03: r += "EV_STORE_CAL";         break;
        case 0x05: r += "EV_CMD_PENDING";       break;
        case 0x06: r += "EV_DAQ_OVERLOAD";      break;
        case 0x07: r += "EV_SESSION_TERMINATED"; break;
        case 0x08: /* EV_TIME_SYNC */
            if (response_fmt_ == 0 || max_cto_ == 8) {
                if (payload.size >= 8) {
                    if (response_fmt_ >= 1) {
                        r += "EV_TIME_SYNC(";
                        r += fmt_trigger_info(b8(payload, 2));
                        r += sfmt(", counter = %u", b8(payload, 3));
                        r += sfmt(", timestamp = %u)", b32(payload, 4));
                    } else {
                        r += sfmt("EV_TIME_SYNC(timestamp = %u)", b32(payload, 4));
                    }
                } else {
                    r += "EV_TIME_SYNC(incomplete)";
                }
            } else {
                if (payload.size >= 4) {
                    const uint8_t pf = b8(payload, 3);
                    r += "EV_TIME_SYNC(";
                    r += fmt_trigger_info(b8(payload, 2));
                    r += sfmt(", payloadFmt = 0x%02x", pf);
                    r += fmt_time_sync_payload(payload, 4, pf);
                    r += ")";
                } else {
                    r += "EV_TIME_SYNC(incomplete)";
                }
            }
            break;
        case 0x09: /* EV_STIM_TIMEOUT */
            if (payload.size >= 6) {
                const uint8_t  info_type    = b8 (payload, 2);
                const uint8_t  failure_type = b8 (payload, 3);
                const uint16_t number       = b16(payload, 4);
                const char*    info_str     = info_type == 0 ? "EVENT_CHANNEL_NUMBER"
                                           : (info_type == 1 ? "DAQ_LIST_NUMBER" : "RESERVED");
                const char*    fail_str     = failure_type == 0 ? "TIMEOUT"
                                           : (failure_type == 1 ? "DTO_CTR_CHECK_FAILED"
                                           : (failure_type <= 127 ? "RESERVED" : "USER_DEFINED"));
                r += sfmt("EV_STIM_TIMEOUT, infoType = %s, failureType = %s, number = %u",
                          info_str, fail_str, number);
            } else {
                r += "EV_STIM_TIMEOUT(incomplete)";
            }
            idx = 6;
            break;
        case 0x0A: r += "EV_SLEEP";     break;
        case 0x0B: r += "EV_WAKE_UP";   break;
        case 0x0C: /* EV_ECU_STATE_CHANGE (XCP 1.5) */
            if (payload.size >= 3)
                r += sfmt("EV_ECU_STATE_CHANGE(stateNumber = %u)", b8(payload, 2));
            else
                r += "EV_ECU_STATE_CHANGE";
            break;
        case 0xFE: r += "EV_USER";      break;
        case 0xFF: r += "EV_TRANSPORT"; break;
        default:
            r += sfmt("0x%02x", event_id);
            break;
    }
    r += hexdump(payload.subspan(idx));
    r += ")";
    return r;
}

/* --------------------------------------------------------------------------
 * Command dissection
 * -------------------------------------------------------------------------- */

std::string Dissector::dissect_command(ByteView payload)
{
    service_request_ = b8(payload, 0);
    last_sub_ = 0;
    std::string r = "-> ";
    std::size_t idx = 1;

    switch (service_request_) {
        case 0xFF: /* CONNECT */
            r += "CONNECT(mode = ";
            r += (b8(payload,1) == 0x00) ? "NORMAL"
               : (b8(payload,1) == 0x01) ? "USER_DEFINED" : "UNKNOWN";
            idx = 2;
            break;
        case 0xFE: r += "DISCONNECT("; break;
        case 0xFD: r += "GET_STATUS("; break;
        case 0xFC: r += "SYNCH(";      break;
        case 0xFB: r += "GET_COMM_MODE_INFO("; break;
        case 0xFA:
        {
            static const char* id_type_names[] = {
                "ASCII_TEXT","A2L_FILENAME","A2L_FILENAME_AND_PATH",
                "URL","A2L_FILE_TO_UPLOAD","EPK","ECU","SYSID"
            };
            const uint8_t idt = b8(payload,1);
            const char* idt_str = (idt <= 7) ? id_type_names[idt]
                                : (idt == 0xDB) ? "VECTOR_MAPNAMES"
                                : (idt == 0xDC) ? "VECTOR_MDI"
                                : (idt >= 128)  ? "USER_DEFINED"
                                :                 "RESERVED";
            r += sfmt("GET_ID(requestedIdentificationType = %s", idt_str);
            idx = 2;
            break;
        }
        case 0xF9:
            r += sfmt("SET_REQUEST(mode = {clearDaqReq = %s"
                       ", storeDaqReqResume = %s, storeDaqReqNoResume = %s"
                       ", storeCalReq = %s}",
                       tf(b8(payload,1) & 0x08),
                       tf(b8(payload,1) & 0x04),
                       tf(b8(payload,1) & 0x02),
                       tf(b8(payload,1) & 0x01));
            r += sfmt(", sessionConfigurationId = %u", b16(payload,2));
            idx = 3;
            break;
        case 0xF8: /* GET_SEED */
            r += sfmt("GET_SEED(mode = \"%s\", \"%s\"",
                       b8(payload,1) == 0 ? "first part of seed" : "remaining part of seed",
                       b8(payload,2) == 0 ? "Resource" : "Don't care");
            idx = 3;
            break;
        case 0xF7:
            r += sfmt("UNLOCK(length = %u, key: ", b8(payload,1));
            idx = 2;
            break;
        case 0xF6:
            r += sfmt("SET_MTA(address = 0x%08x, addressExtension = 0x%02x",
                       b32(payload,4), b8(payload,3));
            upload_remaining_ = 0;  // new MTA cancels pending ID-string upload
            idx = 8;
            break;
        case 0xF5:
            r += sfmt("UPLOAD(numberOfDataElements = %u", b8(payload,1));
            idx = 2;
            break;
        case 0xF4:
            r += sfmt("SHORT_UPLOAD(numberOfDataElements = %u"
                       ", address = 0x%08x, addressExtension = 0x%02x",
                       b8(payload,1), b32(payload,4), b8(payload,3));
            idx = 8;
            break;
        case 0xF3:
            r += sfmt("BUILD_CHECKSUM(blockSize = 0x%08x ", b32(payload,4));
            idx = 8;
            break;
        case 0xF2: { /* TRANSPORT_LAYER_CMD */
            const uint8_t sub = b8(payload,1);
            last_sub_ = sub;
            if (sub == 0xFF && payload.size >= 6) { /* GET_SLAVE_ID */
                /* CAN variant: bytes 2-4 are ASCII "XCP" (0x58 0x43 0x50) */
                if (payload.size <= 8 ||
                    (b8(payload,2) == 0x58 && b8(payload,3) == 0x43 &&
                     b8(payload,4) == 0x50)) {
                    const uint8_t mode = b8(payload,5);
                    r += sfmt("GET_SLAVE_ID(mode = %u [%s]",
                               mode,
                               mode == 0 ? "identify by echo" :
                               mode == 1 ? "confirm by inverse echo" : "unknown");
                } else {
                    /* ETH variant: multicast slave detection */
                    r += sfmt("GET_SLAVE_ID(port = %u"
                               ", multicastAddr = %u.%u.%u.%u",
                               b16(payload,2),
                               b8(payload,4), b8(payload,5),
                               b8(payload,6), b8(payload,7));
                    if (payload.size >= 21) {
                        const uint8_t ipv = b8(payload,20);
                        r += sfmt(", ipVersion = %s",
                                   ipv == 0 ? "IPv4" : "reserved");
                    }
                }
                idx = payload.size;
            } else if (sub == 0xFE && payload.size >= 4) { /* GET_DAQ_ID (CAN) */
                r += sfmt("GET_DAQ_ID(daqListNumber = %u", b16(payload,2));
                idx = 4;
            } else if (sub == 0xFD) {
                if (payload.size >= 21) { /* GET_SLAVE_ID_EXTENDED (ETH) */
                    r += sfmt("GET_SLAVE_ID_EXTENDED(port = %u"
                               ", multicastAddr = %u.%u.%u.%u",
                               b16(payload,2),
                               b8(payload,4), b8(payload,5),
                               b8(payload,6), b8(payload,7));
                    if (payload.size >= 21) {
                        const uint8_t mode = b8(payload,20);
                        r += sfmt(", ipVersion = %s",
                                   (mode & 0x01) == 0 ? "IPv4" : "reserved");
                    }
                    idx = payload.size;
                } else if (payload.size >= 8) { /* SET_DAQ_ID (CAN) */
                    r += sfmt("SET_DAQ_ID(daqListNumber = %u"
                               ", canId = 0x%08x",
                               b16(payload,2), b32(payload,4));
                    idx = 8;
                } else {
                    r += sfmt("TRANSPORT_LAYER_CMD(sub = 0x%02x", sub);
                    idx = 2;
                }
            } else if (sub == 0xFC && payload.size >= 31) { /* SET_SLAVE_IP_ADDRESS (ETH) */
                r += sfmt("SET_SLAVE_IP_ADDRESS(port = %u"
                           ", multicastAddr = %u.%u.%u.%u",
                           b16(payload,2),
                           b8(payload,4), b8(payload,5),
                           b8(payload,6), b8(payload,7));
                const uint8_t mode = b8(payload,20);
                r += sfmt(", ipVersion = %s"
                           ", mac = %02x:%02x:%02x:%02x:%02x:%02x"
                           ", assignedIp = %u.%u.%u.%u",
                           (mode & 0x01) == 0 ? "IPv4" : "reserved",
                           b8(payload,21), b8(payload,22), b8(payload,23),
                           b8(payload,24), b8(payload,25), b8(payload,26),
                           b8(payload,27), b8(payload,28),
                           b8(payload,29), b8(payload,30));
                idx = payload.size;
            } else if (sub == 0xFA && payload.size >= 5) { /* GET_DAQ_CLOCK_MULTICAST */
                r += sfmt("GET_DAQ_CLOCK_MULTICAST(clusterId = %u, counter = %u",
                           b16(payload,2), b8(payload,4));
                idx = payload.size;
            } else {
                r += sfmt("TRANSPORT_LAYER_CMD(sub = 0x%02x", sub);
                idx = 2;
            }
            break;
        }
        case 0xF1:
            r += sfmt("USER_CMD(subCommandCode = %u", b8(payload,1));
            r += "parameters: ";
            r += hexdump(payload.subspan(2));
            idx = 8;
            break;
        case 0xF0:
            r += sfmt("DOWNLOAD(numberOfDataElements = %u, elements: ", b8(payload,1));
            r += hexdump(payload.subspan(2));
            idx = 8;
            break;
        case 0xEF:
            r += sfmt("DOWNLOAD_NEXT(numberOfDataElements = %u, elements: ", b8(payload,1));
            r += hexdump(payload.subspan(2));
            idx = 8;
            break;
        case 0xEE:
            r += "DOWNLOAD_MAX(elements: ";
            r += hexdump(payload.subspan(1));
            idx = 8;
            break;
        case 0xED:
            r += sfmt("SHORT_DOWNLOAD(numberOfDataElements = %u"
                       ", address = 0x%08x, addressExtension = 0x%02x",
                       b8(payload,1), b32(payload,4), b8(payload,3));
            if (payload.size > 8) {
                r += "elements: ";
                r += hexdump(payload.subspan(8));
            }
            idx = 8;
            break;
        case 0xEC:
            r += sfmt("MODIFY_BITS(shiftValue = %u, andMask = 0x%04x, xorMask = 0x%04x",
                       b8(payload,1), b16(payload,2), b16(payload,4));
            idx = 6;
            break;
        case 0xEB:
            r += fmt_set_cal_page_mode(b8(payload,1));
            r = "SET_CAL_PAGE(" + r;
            r += sfmt(", logicalDataSegmentNumber = %u, logicalDataPageNumber = %u",
                       b8(payload,2), b8(payload,3));
            idx = 4;
            break;
        case 0xEA:
            r += sfmt("GET_CAL_PAGE(mode = 0x%02x, logicalDataSegmentNumber = %u, logicalDataPageNumber = %u",
                       b8(payload,1), b8(payload,2), b8(payload,3));
            idx = 4;
            break;
        case 0xE9: r += "GET_PAG_PROCESSOR_INFO("; break;
        case 0xE8: { /* GET_SEGMENT_INFO */
            seg_info_req_.mode         = b8(payload,1);
            seg_info_req_.segment_info = b8(payload,3);
            seg_info_req_.mapping_index = b8(payload,4);
            r += "GET_SEGMENT_INFO(mode = ";
            switch (seg_info_req_.mode) {
                case 0: r += "0 [\"get basic address info for this SEGMENT\"]"; break;
                case 1: r += "1 [\"get standard info for this SEGMENT\"]";      break;
                case 2: r += "2 [\"get address mapping info for this SEGMENT\"]"; break;
                default: r += sfmt("%u [\"*** INVALID ***\"]", seg_info_req_.mode); break;
            }
            r += sfmt(", segmentNumber = %u", b8(payload,2));
            if (seg_info_req_.mode == 0)
                r += sfmt(", segmentInfo = \"%s\"",
                           seg_info_req_.segment_info == 0 ? "address" : "length");
            else if (seg_info_req_.mode == 2)
                r += sfmt(", segmentInfo = \"%s\"",
                           seg_info_req_.segment_info == 0 ? "sourceAddress"
                           : seg_info_req_.segment_info == 1 ? "destinationAddress"
                           : "lengthAddress");
            if (seg_info_req_.mode == 2)
                r += sfmt(", mappingIndex = %u [\"identifier for address mapping range that MAPPING_INFO belongs to\"]",
                           b8(payload,4));
            idx = 5;
            break;
        }
        case 0xE7:
            r += sfmt("GET_PAGE_INFO(segmentNumber = %u, pageNumber = %u",
                       b8(payload,2), b8(payload,3));
            break;
        case 0xE6:
            r += "SET_SEGMENT_MODE(" + fmt_segment_mode(b8(payload,1));
            r += sfmt(", segmentNumber = %u", b8(payload,2));
            break;
        case 0xE5:
            r += sfmt("GET_SEGMENT_MODE(, segmentNumber = %u", b8(payload,2));
            break;
        case 0xE4:
            r += sfmt("COPY_CAL_PAGE("
                       "logicalDataSegmentNumberSource = %u"
                       ", logicalDataPageNumberSource = %u"
                       ", logicalDataSegmentNumberDestination = %u"
                       ", logicalDataPageNumberDestination = %u",
                       b8(payload,1), b8(payload,2), b8(payload,3), b8(payload,4));
            break;
        case 0xE3:
            r += sfmt("CLEAR_DAQ_LIST(daqListNumber = %u", b16(payload,2));
            break;
        case 0xE2:
            r += sfmt("SET_DAQ_PTR(daqListNumber = %u, odtNumber = %u, odtEntryNumber = %u",
                       b16(payload,2), b8(payload,4), b8(payload,5));
            break;
        case 0xE1:
            r += sfmt("WRITE_DAQ(bitOffset = %u, sizeofElement = %u"
                       ", addressExtension = %u, address = 0x%08x",
                       b8(payload,1), b8(payload,2), b8(payload,3), b32(payload,4));
            break;
        case 0xE0:
            r += "SET_DAQ_LIST_MODE(" + fmt_daq_list_mode(b8(payload,1));
            r += sfmt(" , daqListNumber = %u", b16(payload,2));
            r += sfmt(" , eventChannelNumber = %u", b16(payload,4));
            r += sfmt(" , transmissionRatePrescaler = %u", b8(payload,6));
            r += sfmt(" , daqListPriority = %u", b8(payload,7));
            break;
        case 0xDF:
            r += sfmt("GET_DAQ_LIST_MODE(daqListNumber = %u", b16(payload,2));
            idx = 4;
            break;
        case 0xDE: { /* START_STOP_DAQ_LIST */
            const char* modes[] = {"STOP","START","SELECT"};
            r += sfmt("START_STOP_DAQ_LIST(mode = %s, daqListNumber = %u",
                       b8(payload,1) < 3 ? modes[b8(payload,1)] : "UNKNOWN",
                       b16(payload,2));
            break;
        }
        case 0xDD: { /* START_STOP_SYNCH */
            const char* modes[] = {"STOP_ALL","START_SELECTED","STOP_SELECTED"};
            r += sfmt("START_STOP_SYNCH(mode = %s",
                       b8(payload,1) < 3 ? modes[b8(payload,1)] : "UNKNOWN");
            break;
        }
        case 0xDC: r += "GET_DAQ_CLOCK(";        break;
        case 0xDB: r += "READ_DAQ(";             break;
        case 0xDA: r += "GET_DAQ_PROCESSOR_INFO("; break;
        case 0xD9: r += "GET_DAQ_RESOLUTION_INFO("; break;
        case 0xD8:
            r += sfmt("GET_DAQ_LIST_INFO(daqListNumber = %u", b16(payload,2));
            idx = 4;
            break;
        case 0xD7:
            r += sfmt("GET_DAQ_EVENT_INFO(eventChannelNumber = %u", b16(payload,2));
            idx = 4;
            break;
        case 0xD6: r += "FREE_DAQ("; break;
        case 0xD5:
            r += sfmt("ALLOC_DAQ(daqCount = %u", b16(payload,2));
            idx = 4;
            break;
        case 0xD4:
            r += sfmt("ALLOC_ODT(daqListNumber = %u, odtCount = %u",
                       b16(payload,2), b8(payload,4));
            idx = 6;
            break;
        case 0xD3:
            r += sfmt("ALLOC_ODT_ENTRY(daqListNumber = %u, odtNumber = %u, odtEntriesCount = %u",
                       b16(payload,2), b8(payload,4), b8(payload,5));
            idx = 7;
            break;
        case 0xD2: r += "PROGRAM_START("; break;
        case 0xD1: {
            const char* acc[] = {"ABSOLUTE","FUNCTIONAL","\"INVALID\""};
            r += sfmt("PROGRAM_CLEAR(accessMode = %s, clearRange = %u",
                       b8(payload,1) < 2 ? acc[b8(payload,1)] : acc[2],
                       b32(payload,4));
            break;
        }
        case 0xD0:
            r += sfmt("PROGRAM(numberOfDataElements = %u, elements: ", b8(payload,1));
            r += hexdump(payload.subspan(2));
            idx = 8;
            break;
        case 0xCF: r += "PROGRAM_RESET("; break;
        case 0xCE: r += "GET_PGM_PROCESSOR_INFO("; break;
        case 0xCD: {
            sector_info_mode_ = b8(payload,1);
            r += "GET_SECTOR_INFO(mode = ";
            switch (sector_info_mode_) {
                case 0: r += "\"get start address for this SECTOR\""; break;
                case 1: r += "\"get length of this SECTOR[bytes]\"";  break;
                case 2: r += "\"get name length of this SECTOR\"";    break;
                default: break;
            }
            r += sfmt(", sectorNumber = %u", b8(payload,2));
            break;
        }
        case 0xCC:
            r += sfmt("PROGRAM_PREPARE(Codesize[AG] = %u", b16(payload,2));
            break;
        case 0xCB:
            r += sfmt("PROGRAM_FORMAT(compressionMethod = %u"
                       ", encryptionMethod = %u, programmingMethod = %u"
                       ", accessMethod = %u",
                       b8(payload,1), b8(payload,2), b8(payload,3), b8(payload,4));
            break;
        case 0xCA:
            r += sfmt("PROGRAM_NEXT(numberOfDataElements = %u, elements: ", b8(payload,1));
            r += hexdump(payload.subspan(2));
            idx = 8;
            break;
        case 0xC9:
            r += "PROGRAM_MAX(elements: ";
            r += hexdump(payload.subspan(1));
            idx = 8;
            break;
        case 0xC8: {
            r += "PROGRAM_VERIFY(verificationMode = \"";
            r += (b8(payload,1) == 0) ? "request to start internal routine"
                                       : "sending Verification Value";
            r += sfmt("\", verificationType = %u, verificationValue = %u",
                       b16(payload,2), b32(payload,4));
            break;
        }
        case 0xC7: {
            r += "WRITE_DAQ_MULTIPLE(elements = [";
            for (uint8_t i = 0; i < b8(payload,1); ++i) {
                r += sfmt("{bitOffset = %u, sizeofElement = %u"
                           ", address = 0x%08x, addressExtension = %u}, ",
                           b8 (payload, (i * 8) + 2),
                           b8 (payload, (i * 8) + 3),
                           b32(payload, (i * 8) + 4),
                           b8 (payload, (i * 8) + 8));
            }
            r += "]";
            break;
        }
        case 0xC6: { /* TIME_CORRELATION_PROPERTIES */
            const uint8_t sp = b8(payload,1);
            static const char* rfmt[] = {"LEGACY","EXT_RESTRICTED","EXT_ALL","RESERVED"};
            r += sfmt("TIME_CORRELATION_PROPERTIES(setProperties = {responseFmt = %s"
                       ", timeSyncBridge = %u, setClusterId = %u}"
                       ", getPropertiesRequest = 0x%02x, clusterId = %u",
                       rfmt[sp & 0x03], (sp>>2)&0x03, (sp>>4)&0x01,
                       b8(payload,2), b16(payload,4));
            idx = payload.size;
            break;
        }
        case 0xC5: { /* DTO_CTR_PROPERTIES */
            const uint8_t mod = b8(payload,1);
            r += sfmt("DTO_CTR_PROPERTIES(modifier = {modifyRelatedEvent = %u"
                       ", modifyDaqMode = %u, modifyStimMode = %u}"
                       ", eventChannel = %u, relatedEvent = %u, mode = 0x%02x",
                       mod&1, (mod>>1)&1, (mod>>2)&1,
                       b16(payload,2), b16(payload,4), b8(payload,6));
            idx = payload.size;
            break;
        }
        case 0xC0: { /* LEVEL1_CMD: GET_VERSION / SET_DAQ_PACKED_MODE / GET_DAQ_PACKED_MODE */
            const uint8_t sub = b8(payload,1);
            last_sub_ = sub;
            if (sub == 0x00) {
                r += "GET_VERSION(";
                idx = 2;
            } else if (sub == 0x01) { /* SET_DAQ_PACKED_MODE */
                const uint8_t dpm = b8(payload,4);
                r += sfmt("SET_DAQ_PACKED_MODE(daqList = %u, %s",
                           b16(payload,2), fmt_dpm_mode(dpm).c_str());
                if ((dpm == 1 || dpm == 2) && payload.size >= 8) {
                    r += sfmt(", tsModeRaw = 0x%02x (ptsm = %s), sampleCount = %u",
                               b8(payload,5),
                               (b8(payload,5) & 0x03) == 0 ? "LAST_SAMPLE" : "FIRST_SAMPLE",
                               b16(payload,6));
                }
                idx = payload.size;
            } else if (sub == 0x02) { /* GET_DAQ_PACKED_MODE */
                r += sfmt("GET_DAQ_PACKED_MODE(daqList = %u", b16(payload,2));
                idx = payload.size;
            } else {
                r += sfmt("LEVEL1_CMD(sub = 0x%02x", sub);
                idx = 2;
            }
            break;
        }
        default:   break;
    }
    r += hexdump(payload.subspan(idx));
    r += ")";
    return r;
}

/* --------------------------------------------------------------------------
 * Response dissection
 * -------------------------------------------------------------------------- */

std::string Dissector::dissect_response(ByteView payload, bool include_dtos)
{
    const uint8_t code = b8(payload, 0);
    std::string r = "<- ";

    switch (code) {
        case 0xFF: /* Positive response */
            r += "OK";
            r += dissect_positive_response(payload);
            break;
        case 0xFE: { /* Error */
            struct { uint8_t code; const char* name; } errs[] = {
                {0x00,"CMD_SYNCH"},{0x10,"CMD_BUSY"},{0x11,"DAQ_ACTIVE"},
                {0x12,"PGM_ACTIVE"},{0x20,"CMD_UNKNOWN"},{0x21,"CMD_SYNTAX"},
                {0x22,"OUT_OF_RANGE"},{0x23,"WRITE_PROTECTED"},{0x24,"ACCESS_DENIED"},
                {0x25,"ACCESS_LOCKED"},{0x26,"PAGE_NOT_VALID"},{0x27,"MODE_NOT_VALID"},
                {0x28,"SEGMENT_NOT_VALID"},{0x29,"SEQUENCE"},{0x2A,"DAQ_CONFIG"},
                {0x30,"MEMORY_OVERFLOW"},{0x31,"GENERIC"},{0x32,"VERIFY"},
                {0x33,"RESOURCE_TEMPORARY_NOT_ACCESSIBLE"},
                {0x34,"SUBCMD_UNKNOWN"},{0x35,"TIMECORR_STATE_CHANGE"},
                {0xFF,"SUCCESS"}
            };
            r += "ERROR(";
            const char* name = nullptr;
            for (auto& e : errs) { if (e.code == b8(payload,1)) { name = e.name; break; } }
            if (name) r += name;
            else      r += hexdump(payload.subspan(1));
            r += ")";
            break;
        }
        case 0xFD: /* Event */
            r += fmt_event(payload);
            break;
        case 0xFC: /* Service Request */
            r += "SERVICE REQ";
            r += hexdump(payload.subspan(1));
            break;
        default: /* DTO */
            if (include_dtos) {
                r += sfmt("DTO(pid = %u, ", code);
                r += hexdump(payload.subspan(1));
                r += ")";
            } else {
                r.clear(); /* suppress DTO output when not requested */
            }
            break;
    }
    service_request_ = 0;
    last_sub_ = 0;
    return r;
}

std::string Dissector::dissect_positive_response(ByteView payload)
{
    std::string r;

    switch (service_request_) {
        case 0xFF: /* CONNECT */
            r += "(";
            r += fmt_resources(b8(payload,1), 0);
            r += ", ";
            r += fmt_comm_mode_basic(b8(payload,2));
            r += sfmt(", maxCto = %d", b8(payload,3));
            max_cto_ = b8(payload,3);  // store for EV_TIME_SYNC format selection
            r += sfmt(", maxDto = %d", b16(payload,4));
            r += sfmt(", protocolLayerVersion = %d", b8(payload,6));
            r += sfmt(", transportLayerVersion = %d", b8(payload,7));
            r += ")";
            break;
        case 0xFD: /* GET_STATUS */
            r += "(";
            r += fmt_session_status(b8(payload,1));
            r += ", ";
            r += fmt_resources(b8(payload,2), 1);
            r += sfmt(", sessionConfigurationId = %d", b16(payload,4));
            r += ")";
            break;
        case 0xFB: /* GET_COMM_MODE_INFO */
            r += sfmt("(commModeOptional = {masterBlockMode = %s"
                       ", interleavedMode = %s}",
                       tf(b8(payload,2) & 0x01),
                       tf(b8(payload,2) & 0x02));
            r += sfmt(", maxBs = %u", b8(payload,4));
            r += sfmt(", minSt = %u", b8(payload,5));
            r += sfmt(", queueSize = %u", b8(payload,6));
            r += sfmt(", XCPDriverVersion = %u.%u",
                       (b8(payload,7) & 0xf0) >> 4, b8(payload,7) & 0x0f);
            r += ")";
            break;
        case 0xFA: /* GET_ID */
        {
            const uint8_t mode    = b8(payload,1);
            const bool    xfer    = (mode & 0x01) != 0;  // 1=inline, 0=via UPLOAD
            const bool    compr   = (mode & 0x02) != 0;
            const uint32_t id_len = b32(payload,4);
            r += sfmt("(transferMode = %s, compressedEncrypted = %s, length = %u",
                       xfer ? "inline" : "via_UPLOAD", tf(compr), id_len);
            if (xfer && payload.size > 8) {
                const std::size_t dlen = std::min<std::size_t>(payload.size - 8, id_len);
                if (compr) {
                    r += ", data: ";
                    r += hexdump(payload.subspan(8));
                } else {
                    r += ", idString = \"";
                    r += std::string(reinterpret_cast<const char*>(payload.data + 8), dlen);
                    r += "\"";
                }
            } else if (!xfer && !compr && id_len > 0) {
                upload_remaining_ = id_len;
            }
            r += ")";
            break;
        }
        case 0xF8: /* GET_SEED */
            r += sfmt("(length = %u, seed: ", b8(payload,1));
            r += hexdump(payload.subspan(2));
            r += ")";
            break;
        case 0xF7: /* UNLOCK */
            r += "(";
            r += fmt_resources(b8(payload,1), 1);
            r += ")";
            break;
        case 0xF5: /* UPLOAD */
            if (upload_remaining_ > 0 && payload.size > 1) {
                const std::size_t dlen = std::min(payload.size - 1, upload_remaining_);
                r += sfmt("(idString = \"%s\"",
                           std::string(reinterpret_cast<const char*>(payload.data + 1), dlen).c_str());
                upload_remaining_ -= dlen;
                if (upload_remaining_ > 0)
                    r += sfmt(", remaining = %zu", upload_remaining_);
            } else {
                r += "(elements: ";
                r += hexdump(payload.subspan(1));
            }
            r += ")";
            break;
        case 0xF3: /* BUILD_CHECKSUM */
            r += "(";
            r += fmt_checksum_method(b8(payload,1));
            r += sfmt(", checksum = 0x%08x)", b32(payload,4));
            break;
        case 0xF2: /* TRANSPORT_LAYER_CMD */
            if (last_sub_ == 0xFF) { /* GET_SLAVE_ID response */
                if (payload.size >= 4 &&
                    b8(payload,1) == 0x58 && b8(payload,2) == 0x43 &&
                    b8(payload,3) == 0x50) {
                    /* CAN: identify by echo */
                    r += "(echo = \"XCP\"";
                    if (payload.size >= 8)
                        r += sfmt(", canIdCmdStim = 0x%08x", b32(payload,4));
                    r += ")";
                } else if (payload.size >= 4 &&
                           b8(payload,1) == 0xA7 && b8(payload,2) == 0xBC &&
                           b8(payload,3) == 0xAF) {
                    /* CAN: confirm by inverse echo */
                    r += "(inverseEcho = 0xA7 0xBC 0xAF";
                    if (payload.size >= 8)
                        r += sfmt(", canIdCmdStim = 0x%08x", b32(payload,4));
                    r += ")";
                } else if (payload.size >= 24) {
                    /* ETH: GET_SLAVE_ID response */
                    r += sfmt("(slaveIp = %u.%u.%u.%u",
                               b8(payload,0), b8(payload,1),
                               b8(payload,2), b8(payload,3));
                    if (payload.size >= 20) {
                        r += sfmt(", slavePort = %u", b16(payload,16));
                        const uint8_t st = b8(payload,18);
                        r += sfmt(", status = 0x%02x", st);
                        r += sfmt(" [proto=%s, ipVer=%s, avail=%s]",
                                   (st & 0x03) == 0 ? "TCP" :
                                   (st & 0x03) == 1 ? "UDP" :
                                   (st & 0x03) == 2 ? "both" : "reserved",
                                   (st & 0x04) ? "reserved" : "IPv4",
                                   (st & 0x08) ? "in use" : "free");
                        r += sfmt(", resource = 0x%02x", b8(payload,19));
                        r += sfmt(", idLength = %u", b32(payload,20));
                    }
                    r += ")";
                } else {
                    r += "("; r += hexdump(payload.subspan(1)); r += ")";
                }
            } else if (last_sub_ == 0xFE) { /* GET_DAQ_ID (CAN) */
                r += sfmt("(canIdFixed = %u", b8(payload,1));
                if (payload.size >= 8)
                    r += sfmt(", canId = 0x%08x", b32(payload,4));
                r += ")";
            } else if (last_sub_ == 0xFD) {
                if (payload.size >= 2 && b8(payload,1) == 0xFD) {
                    /* ETH: GET_SLAVE_ID_EXTENDED response */
                    r += sfmt("(subCmd = 0xFD, slaveIp = %u.%u.%u.%u",
                               b8(payload,2), b8(payload,3),
                               b8(payload,4), b8(payload,5));
                    if (payload.size >= 22) {
                        r += sfmt(", slavePort = %u", b16(payload,18));
                        const uint8_t st = b8(payload,20);
                        r += sfmt(", status = 0x%02x", st);
                        r += sfmt(" [proto=%s, ipVer=%s, avail=%s]",
                                   (st & 0x03) == 0 ? "TCP" :
                                   (st & 0x03) == 1 ? "UDP" :
                                   (st & 0x03) == 2 ? "both" : "reserved",
                                   (st & 0x04) ? "reserved" : "IPv4",
                                   (st & 0x08) ? "in use" : "free");
                        r += sfmt(", resource = 0x%02x", b8(payload,21));
                        if (payload.size >= 26)
                            r += sfmt(", idLength = %u", b32(payload,22));
                    }
                    r += ")";
                } else {
                    /* CAN: SET_DAQ_ID — basic positive response */
                    r += "(";
                    if (payload.size > 1) r += hexdump(payload.subspan(1));
                    r += ")";
                }
            } else if (last_sub_ == 0xFC) {
                if (payload.size >= 2 && b8(payload,1) == 0xFC) {
                    /* ETH: SET_SLAVE_IP_ADDRESS positive response */
                    r += sfmt("(subCmd = 0xFC, status = %u [%s]"
                               ", mac = %02x:%02x:%02x:%02x:%02x:%02x)",
                               b8(payload,2),
                               b8(payload,2) == 0 ? "valid" :
                               b8(payload,2) == 1 ? "activating" :
                               b8(payload,2) == 2 ? "manual action needed" : "unknown",
                               payload.size >= 9 ? b8(payload,3) : 0,
                               payload.size >= 9 ? b8(payload,4) : 0,
                               payload.size >= 9 ? b8(payload,5) : 0,
                               payload.size >= 9 ? b8(payload,6) : 0,
                               payload.size >= 9 ? b8(payload,7) : 0,
                               payload.size >= 9 ? b8(payload,8) : 0);
                } else {
                    r += "("; r += hexdump(payload.subspan(1)); r += ")";
                }
            } else {
                r += "(";
                r += hexdump(payload.subspan(1));
                r += ")";
            }
            break;
        case 0xE9: /* GET_PAG_PROCESSOR_INFO */
            r += sfmt("(maxSegments = %u, ", b8(payload,1));
            r += fmt_pag_processor_info(b8(payload,2));
            r += ")";
            break;
        case 0xE8: /* GET_SEGMENT_INFO */
            r += "(";
            if (seg_info_req_.mode == 0) {
                r += seg_info_req_.segment_info == 0
                     ? sfmt("address = 0x%08x", b32(payload,4))
                     : sfmt("length = %u",      b32(payload,4));
            } else if (seg_info_req_.mode == 1) {
                r += sfmt("maxPages = %u",          b8(payload,1));
                r += sfmt(", addressExtension = %u", b8(payload,2));
                r += sfmt(", maxMapping = %u",       b8(payload,3));
                r += sfmt(", compressionMethod = %u", b8(payload,4));
                r += sfmt(", encryptionMethod = %u", b8(payload,5));
            } else if (seg_info_req_.mode == 2) {
                if      (seg_info_req_.segment_info == 0)
                    r += sfmt(", sourceAddress = 0x%08x",      b32(payload,4));
                else if (seg_info_req_.segment_info == 1)
                    r += sfmt(", destinationAddress = 0x%08x", b32(payload,4));
                else if (seg_info_req_.segment_info == 2)
                    r += sfmt(", length = %u",                 b32(payload,4));
            }
            r += ")";
            break;
        case 0xEA: /* GET_CAL_PAGE */
            r += sfmt("(segmentNumber = %u, pageNumber = %u)", b8(payload,2), b8(payload,3));
            break;
        case 0xE7: /* GET_PAGE_INFO */
            r += "(";
            r += fmt_page_info(b8(payload,1));
            r += sfmt(", initSegment = %u)", b8(payload,2));
            break;
        case 0xE5: /* GET_SEGMENT_MODE */
            r += "(";
            r += fmt_segment_mode(b8(payload,2));
            r += ")";
            break;
        case 0xDE: /* START_STOP_DAQ_LIST */
            r += sfmt("(firstPID = %u)", b8(payload,1));
            break;
        case 0xDC: /* GET_DAQ_CLOCK */
            if (response_fmt_ == 0 || max_cto_ == 8) {
                r += sfmt("(timestamp = %u)", b32(payload,4));
            } else {
                const uint8_t pf = b8(payload,3);
                r += "(";
                r += fmt_trigger_info(b8(payload,2));
                r += sfmt(", payloadFmt = 0x%02x", pf);
                r += fmt_time_sync_payload(payload, 4, pf);
                r += ")";
            }
            break;
        case 0xDA: /* GET_DAQ_PROCESSOR_INFO */
            r += "(";
            r += fmt_daq_properties(b8(payload,1));
            r += sfmt(", minDaq = %u",          b8(payload,6));
            r += sfmt(", maxDaq = %u",           b16(payload,2));
            r += sfmt(", maxEventChannel = %u",  b16(payload,4));
            r += ", ";
            r += fmt_daq_key_byte(b8(payload,7));
            r += ")";
            break;
        case 0xD9: /* GET_DAQ_RESOLUTION_INFO */
            r += sfmt("(granularityOdtEntrySizeDaq = %u", b8(payload,1));
            r += sfmt(", maxOdtEntrySizeDaq = %u",        b8(payload,2));
            r += sfmt(", granularityOdtEntrySizeStim = %u", b8(payload,3));
            r += sfmt(", maxOdtEntrySizeStim = %u",        b8(payload,4));
            r += ", ";
            r += fmt_daq_timestamp_mode(b8(payload,5));
            r += sfmt(", timestampTicks = %u)", b16(payload,6));
            break;
        case 0xDF: /* GET_DAQ_LIST_MODE */
            r += "(";
            r += fmt_daq_get_list_mode(b8(payload,1));
            r += sfmt(", currentEventChannelNumber = %u", b16(payload,4));
            r += sfmt(", currentPrescaler = %u",           b8(payload,6));
            r += sfmt(", currentDaqListPriority = %u)",    b8(payload,7));
            break;
        case 0xD7: /* GET_DAQ_EVENT_INFO */
            r += "(";
            r += fmt_daq_event_properties(b8(payload,1));
            r += sfmt(", maxDaqList = %u",       b8(payload,2));
            r += sfmt(", channelNameLength = %u", b8(payload,3));
            if (b8(payload,4) == 0) {
                r += ", channelTimeCycle = \"not cyclic\", channelTimeUnit = \"N/A\"";
            } else {
                r += sfmt(", channelTimeCycle = %u, ", b8(payload,4));
                r += fmt_event_channel_time_unit(b8(payload,5));
            }
            r += sfmt(", channelPriority = %u)", b8(payload,6));
            break;
        case 0xD8: /* GET_DAQ_LIST_INFO */
            r += "(";
            r += fmt_daq_list_properties(b8(payload,1));
            r += sfmt(", maxOdt = %u",        b8(payload,2));
            r += sfmt(", maxOdtEntries = %u", b8(payload,3));
            r += sfmt(", fixedEvent = %u)",   b16(payload,4));
            break;
        case 0xDB: /* READ_DAQ */
            r += sfmt("(bitOffset = %u, elementSize = %u"
                       ", addressExtension = 0x%02x, address = 0x%08x)",
                       b8(payload,1), b8(payload,2),
                       b8(payload,3), b32(payload,4));
            break;
        case 0xD2: /* PROGRAM_START */
            r += "(";
            r += fmt_pgm_comm_mode(b8(payload,2));
            r += sfmt(", maxCtoPgm = %u",    b8(payload,3));
            r += sfmt(", maxBsPgm = %u",     b8(payload,4));
            r += sfmt(", minStPgm = %u",     b8(payload,5));
            r += sfmt(", queueSizePgm = %u)", b8(payload,6));
            break;
        case 0xCE: /* GET_PGM_PROCESSOR_INFO */
            r += "(";
            r += fmt_pgm_properties(b8(payload,1));
            r += sfmt(", maxSector = %u)", b8(payload,2));
            break;
        case 0xCD: /* GET_SECTOR_INFO */
            r += "(";
            switch (sector_info_mode_) {
                case 0: case 1:
                    r += sfmt("clearSequenceNumber = %u",      b8(payload,1));
                    r += sfmt(", programSequenceNumber = %u",  b8(payload,2));
                    r += sfmt(", programmingMethod = %u",      b8(payload,3));
                    r += sfmt(", %s = 0x%08x",
                               sector_info_mode_ == 0 ? "startAddress" : "length",
                               b32(payload,4));
                    break;
                case 2:
                    r += sfmt("nameLength = %u", b8(payload,1));
                    break;
                default: break;
            }
            r += ")";
            break;
        case 0xC6: /* TIME_CORRELATION_PROPERTIES */
            response_fmt_ = b8(payload,1) & 0x03;  // store new response format
            r += "(";
            r += fmt_tc_slave_config(b8(payload,1));
            r += ", ";
            r += fmt_observable_clocks(b8(payload,2));
            r += ", ";
            r += fmt_tc_sync_state(b8(payload,3));
            r += ", ";
            r += fmt_tc_clock_info(b8(payload,4));
            r += sfmt(", clusterId = %u)", b16(payload,6));
            break;
        case 0xC5: /* DTO_CTR_PROPERTIES */
            r += "(";
            r += fmt_dto_ctr_properties(b8(payload,1));
            r += sfmt(", currentRelatedEvent = %u, mode = 0x%02x)",
                       b16(payload,2), b8(payload,4));
            break;
        case 0xC0: /* LEVEL1_CMD response */
            if (last_sub_ == 0x00) { /* GET_VERSION */
                r += sfmt("(protocolLayer = %u.%u, transportLayer = %u.%u)",
                           b8(payload,2), b8(payload,3),
                           b8(payload,4), b8(payload,5));
            } else if (last_sub_ == 0x02) { /* GET_DAQ_PACKED_MODE */
                const uint8_t dpm = b8(payload,2);
                r += sfmt("(%s", fmt_dpm_mode(dpm).c_str());
                if ((dpm == 1 || dpm == 2) && payload.size >= 7) {
                    r += sfmt(", tsModeRaw = 0x%02x (ptsm = %s), sampleCount = %u",
                               b8(payload,3),
                               (b8(payload,3) & 0x03) == 0 ? "LAST_SAMPLE" : "FIRST_SAMPLE",
                               b16(payload,4));
                }
                r += ")";
            } else {
                r += "("; r += hexdump(payload.subspan(1)); r += ")";
            }
            break;
        default:
            r += "(";
            r += hexdump(payload.subspan(1));
            r += ")";
            break;
    }
    return r;
}

} // namespace xcp
