/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause) */
/*
 * xcpdump.cpp — dump and explain ASAM MC-1 XCP protocol CAN frames.
 *
 * Copyright (c) 2021 Christoph Schueler
 *
 * SocketCAN frontend for libxcpdissect.
 * Replaces the original xcpdump.c while preserving identical CLI and output.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <libgen.h>
#include <strings.h>
#include <unistd.h>

#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <linux/can.h>
#include <linux/can/raw.h>
#include <linux/sockios.h>

#include "../../lib/xcpdissect.hpp"
#include "../../terminal.h"

#define NO_CAN_ID 0xFFFFFFFFU

static const int canfd_on = 1;

static void print_usage(char* prg)
{
    fprintf(stderr, "\nUsage: %s [options] <CAN interface>\n", prg);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "         -m <can_id>  (XCP master can_id. Use 8 digits for extended IDs)\n");
    fprintf(stderr, "         -s <can_id>  (XCP slave can_id. Use 8 digits for extended IDs)\n");
    fprintf(stderr, "         -d           (include DTOs)\n");
    fprintf(stderr, "         -c           (color mode)\n");
    fprintf(stderr, "         -t <type>    (timestamp: (a)bsolute/(d)elta/(z)ero/(A)bsolute w date)\n");
    fprintf(stderr, "\nCAN IDs and addresses are given and expected as hexadecimal values.\n");
}

int main(int argc, char** argv)
{
    int            s;
    struct sockaddr_can addr{};
    struct can_filter   rfilter[2]{};
    struct canfd_frame  frame{};
    int            nbytes;
    canid_t        src       = NO_CAN_ID;
    canid_t        dst       = NO_CAN_ID;
    int            ext       = 0;
    int            rx_ext    = 0;
    int            extaddr   = 0;
    int            rx_extaddr = 0;
    int            extany    = 0;
    int            rx_extany = 0;
    int            color     = 0;
    int            timestamp = 0;
    int            dtos      = 0;
    struct timeval tv{}, last_tv{};
    int            opt;

    xcp::Dissector dissector;

    while ((opt = getopt(argc, argv, "m:s:adct:?")) != -1) {
        switch (opt) {
            case 'm':
                dst = strtoul(optarg, nullptr, 16);
                if (strlen(optarg) > 7) dst |= CAN_EFF_FLAG;
                break;
            case 's':
                src = strtoul(optarg, nullptr, 16);
                if (strlen(optarg) > 7) src |= CAN_EFF_FLAG;
                break;
            case 'd': dtos  = 1; break;
            case 'c': color = 1; break;
            case 'a': break; /* reserved */
            case 't':
                timestamp = optarg[0];
                if (timestamp != 'a' && timestamp != 'A' &&
                    timestamp != 'd' && timestamp != 'z') {
                    printf("%s: unknown timestamp mode '%c' - ignored\n",
                           basename(argv[0]), optarg[0]);
                    timestamp = 0;
                }
                break;
            case '?':
                print_usage(basename(argv[0]));
                return 0;
            default:
                fprintf(stderr, "Unknown option %c\n", opt);
                print_usage(basename(argv[0]));
                return 1;
        }
    }

    if (rx_ext && !ext) { print_usage(basename(argv[0])); return 0; }
    if ((argc - optind) != 1 || src == NO_CAN_ID || dst == NO_CAN_ID) {
        print_usage(basename(argv[0])); return 0;
    }

    if ((s = socket(PF_CAN, SOCK_RAW, CAN_RAW)) < 0) { perror("socket"); return 1; }
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &canfd_on, sizeof(canfd_on));

    auto setup_filter = [](can_filter& f, canid_t id) {
        if (id & CAN_EFF_FLAG) {
            f.can_id   = id & (CAN_EFF_MASK | CAN_EFF_FLAG);
            f.can_mask = CAN_EFF_MASK | CAN_EFF_FLAG | CAN_RTR_FLAG;
        } else {
            f.can_id   = id & CAN_SFF_MASK;
            f.can_mask = CAN_SFF_MASK | CAN_EFF_FLAG | CAN_RTR_FLAG;
        }
    };
    setup_filter(rfilter[0], src);
    setup_filter(rfilter[1], dst);
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, &rfilter, sizeof(rfilter));

    addr.can_family  = AF_CAN;
    addr.can_ifindex = if_nametoindex(argv[optind]);
    if (bind(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }

    while (true) {
        nbytes = read(s, &frame, sizeof(frame));
        if (nbytes < 0) { perror("read"); return 1; }
        if (nbytes != CAN_MTU && nbytes != CANFD_MTU) {
            fprintf(stderr, "read: incomplete CAN frame %zu %d\n", sizeof(frame), nbytes);
            return 1;
        }

        if (frame.can_id == src && ext && !extany && extaddr != frame.data[0]) continue;
        if (frame.can_id == dst && rx_ext && !rx_extany && rx_extaddr != frame.data[0]) continue;

        if (color)
            printf("%s", (frame.can_id == src) ? FGRED : FGBLUE);

        if (timestamp) {
            ioctl(s, SIOCGSTAMP, &tv);
            switch (timestamp) {
                case 'a':
                    printf("(%ld.%06ld) ", tv.tv_sec, tv.tv_usec);
                    break;
                case 'A': {
                    struct tm tm{};
                    char timestring[25];
                    tm = *localtime(&tv.tv_sec);
                    strftime(timestring, 24, "%Y-%m-%d %H:%M:%S", &tm);
                    printf("(%s.%06ld) ", timestring, tv.tv_usec);
                    break;
                }
                case 'd': case 'z': {
                    if (last_tv.tv_sec == 0) last_tv = tv;
                    struct timeval diff{};
                    diff.tv_sec  = tv.tv_sec  - last_tv.tv_sec;
                    diff.tv_usec = tv.tv_usec - last_tv.tv_usec;
                    if (diff.tv_usec < 0) { diff.tv_sec--; diff.tv_usec += 1000000; }
                    if (diff.tv_sec  < 0) { diff.tv_sec = diff.tv_usec = 0; }
                    printf("(%ld.%06ld) ", diff.tv_sec, diff.tv_usec);
                    if (timestamp == 'd') last_tv = tv;
                    break;
                }
                default: break;
            }
        }

        if (frame.can_id & CAN_EFF_FLAG)
            printf(" %s  %8X", argv[optind], frame.can_id & CAN_EFF_MASK);
        else
            printf(" %s  %3X", argv[optind], frame.can_id & CAN_SFF_MASK);

        if (ext) printf("{%02X}", frame.data[0]);

        printf(nbytes == CAN_MTU ? "  [%d]  " : " [%02d]  ", frame.len);

        /* --- XCP dissection --- */
        xcp::Direction dir = (frame.can_id == src)
                             ? xcp::Direction::COMMAND
                             : xcp::Direction::RESPONSE;
        xcp::ByteView payload{frame.data, static_cast<std::size_t>(frame.len)};
        std::string decoded = dissector.dissect(payload, dir, dtos != 0);
        if (!decoded.empty()) printf("%s", decoded.c_str());

        if (color) printf("%s", ATTRESET);
        printf("\n");
        fflush(stdout);
    }

    close(s);
    return 0;
}
