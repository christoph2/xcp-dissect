/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause) */
/*
 * xcpdissect.hpp — C++ API for the XCP frame dissection library
 *
 * Copyright (c) 2026 Christoph Schueler
 * All rights reserved.
 *
 * Transport-layer agnostic: the library operates on raw XCP payload bytes
 * (no CAN/USB/ETH framing). The caller is responsible for extracting the
 * payload from the transport frame and determining the direction.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace xcp {

/** Transport layers supported by xcpdump frontends. */
enum class TransportLayer : uint8_t {
    CAN,  /**< XCP on CAN / CAN FD (ISO 17987-1) */
    USB,  /**< XCP on USB            (ASAM XCP Part 5) */
    ETH,  /**< XCP on Ethernet/UDP   (ASAM XCP Part 4) */
};

/** Frame direction relative to the master (tool side). */
enum class Direction : uint8_t {
    COMMAND,   /**< Master → Slave:  CMD or STIM */
    RESPONSE,  /**< Slave  → Master: RES, ERR, EV, SERV, or DTO */
};

/**
 * Non-owning, read-only view over a byte buffer.
 * Compatible with C++17; can be constructed from std::span in C++20.
 */
struct ByteView {
    const uint8_t* data{nullptr};
    std::size_t    size{0};

    constexpr ByteView() = default;
    constexpr ByteView(const uint8_t* d, std::size_t s) : data(d), size(s) {}

    constexpr uint8_t operator[](std::size_t i) const { return data[i]; }
    constexpr bool    empty()                   const { return size == 0; }
    constexpr ByteView subspan(std::size_t offset) const {
        return {data + offset, size > offset ? size - offset : 0u};
    }
};

/**
 * Stateful XCP frame dissector.
 *
 * A single Dissector instance should be used for the lifetime of one XCP
 * session so that request/response correlation (tracking the last issued
 * service request) works correctly.
 *
 * Thread-safety: NOT thread-safe — use one instance per thread/session.
 */
class Dissector {
public:
    Dissector() = default;

    /**
     * Dissect one XCP payload and return a human-readable description.
     *
     * @param payload      Raw XCP bytes (transport-layer headers stripped).
     * @param direction    COMMAND (master→slave) or RESPONSE (slave→master).
     * @param include_dtos When true, DTO frames in responses are decoded.
     * @return             Human-readable string (no trailing newline).
     */
    std::string dissect(ByteView payload, Direction direction,
                        bool include_dtos = false);

private:
    /* last CMD opcode, needed to interpret the matching positive response */
    uint8_t service_request_{0};

    /* state saved from GET_SEGMENT_INFO request for response decoding */
    struct GetSegmentInfoReq {
        uint8_t mode{0};
        uint8_t segment_info{0};
        uint8_t mapping_index{0};
    } seg_info_req_{};

    uint8_t sector_info_mode_{0};

    /* XCP 1.5 time-correlation state */
    uint8_t response_fmt_{0};    // 0=legacy, 1=ext-restricted, 2=ext-all
    uint8_t max_cto_{0};         // MAX_CTO from CONNECT response (0=unknown)
    uint8_t last_sub_{0};        // last Level-1 sub-command (for 0xC0/0xF2 response)
    std::size_t upload_remaining_{0};  // bytes remaining to decode as ID string (0=off)

    /* --- direction-level dissectors --- */
    std::string dissect_command (ByteView payload);
    std::string dissect_response(ByteView payload, bool include_dtos);
    std::string dissect_positive_response(ByteView payload);

    /* --- static formatters (no session state needed) --- */
    static std::string hexdump(ByteView data);
    static std::string fmt_resources             (uint8_t res, uint8_t variant);
    static std::string fmt_comm_mode_basic       (uint8_t mode);
    static std::string fmt_session_status        (uint8_t status);
    static std::string fmt_set_cal_page_mode     (uint8_t mode);
    static std::string fmt_checksum_method       (uint8_t meth);
    static std::string fmt_pag_processor_info    (uint8_t props);
    static std::string fmt_page_info             (uint8_t props);
    static std::string fmt_segment_mode          (uint8_t mode);
    static std::string fmt_daq_list_mode         (uint8_t mode);
    static std::string fmt_daq_properties        (uint8_t props);
    static std::string fmt_daq_key_byte          (uint8_t key);
    static std::string fmt_daq_timestamp_mode    (uint8_t mode);
    static std::string fmt_daq_get_list_mode     (uint8_t mode);
    static std::string fmt_daq_event_properties  (uint8_t props);
    static std::string fmt_event_channel_time_unit(uint8_t unit);
    static std::string fmt_daq_list_properties   (uint8_t props);
    static std::string fmt_pgm_comm_mode         (uint8_t mode);
    static std::string fmt_pgm_properties        (uint8_t props);
    std::string        fmt_event                 (ByteView payload);

    /* XCP 1.5 time-correlation formatters */
    static std::string fmt_tc_slave_config       (uint8_t sc);
    static std::string fmt_observable_clocks     (uint8_t oc);
    static std::string fmt_tc_sync_state         (uint8_t ss);
    static std::string fmt_tc_clock_info         (uint8_t ci);
    static std::string fmt_trigger_info          (uint8_t ti);
    static std::string fmt_time_sync_payload     (ByteView payload, std::size_t offset, uint8_t payload_fmt);
    static std::string fmt_dto_ctr_properties    (uint8_t pp);
    static std::string fmt_dpm_mode              (uint8_t mode);
};

} // namespace xcp
