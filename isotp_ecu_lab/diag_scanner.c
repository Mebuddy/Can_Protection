#define _POSIX_C_SOURCE 200809L

#include "isotp_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ANSI_GREEN  "\033[32m"
#define ANSI_RED    "\033[31m"
#define ANSI_RESET  "\033[0m"

#define POLL_INTERVAL_MS    1000
#define RX_TIMEOUT_MS       1000

static volatile sig_atomic_t g_running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void sleep_ms(int ms) {
    if (ms <= 0) {
        return;
    }
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        if (!g_running) {
            break;
        }
    }
}

static int open_can_socket(const char *ifname) {
    int sock = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (sock < 0) {
        perror("socket(PF_CAN)");
        return -1;
    }

    struct can_filter rfilter[1];
    rfilter[0].can_id = RESP_CAN_ID;
    rfilter[0].can_mask = CAN_SFF_MASK;
    if (setsockopt(sock, SOL_CAN_RAW, CAN_RAW_FILTER, rfilter, sizeof(rfilter)) < 0) {
        perror("setsockopt(CAN_RAW_FILTER)");
        close(sock);
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("ioctl(SIOCGIFINDEX)");
        close(sock);
        return -1;
    }

    struct sockaddr_can addr;
    memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind(AF_CAN)");
        close(sock);
        return -1;
    }

    return sock;
}

static void drain_rx_socket(int sock) {
    struct pollfd pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
    struct can_frame frame;
    while (poll(&pfd, 1, 0) > 0) {
        if (read(sock, &frame, sizeof(frame)) <= 0) {
            break;
        }
    }
}

static int send_can_frame(int sock, uint32_t can_id, const uint8_t *data, uint8_t len) {
    struct can_frame frame;
    memset(&frame, 0, sizeof(frame));
    frame.can_id = can_id;
    frame.can_dlc = 8;
    if (len > 8) {
        len = 8;
    }
    memcpy(frame.data, data, len);

    ssize_t nbytes = write(sock, &frame, sizeof(frame));
    if (nbytes != (ssize_t)sizeof(frame)) {
        return -1;
    }
    return 0;
}

static int recv_can_frame(int sock, struct can_frame *frame, int timeout_ms) {
    struct pollfd pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
    int ret = poll(&pfd, 1, timeout_ms);
    if (ret <= 0) {
        return -1;
    }
    ssize_t nbytes = read(sock, frame, sizeof(*frame));
    if (nbytes != (ssize_t)sizeof(*frame)) {
        return -1;
    }
    return 0;
}

static int send_fc_cts(int sock) {
    uint8_t fc[8] = {0};
    fc[0] = (uint8_t)(PCI_FC | FC_CTS);
    fc[1] = 0x00U; /* BS = 0 */
    fc[2] = (uint8_t)STMIN_DEFAULT_MS;
    return send_can_frame(sock, REQ_CAN_ID, fc, 8);
}

static int isotp_send_sf_and_recv(int sock, const uint8_t *req, uint8_t req_len,
                                  uint8_t *resp, size_t max_resp, size_t *resp_len) {
    if (req_len == 0 || req_len > 7) {
        return -1;
    }

    drain_rx_socket(sock);

    uint8_t sf[8] = {0};
    sf[0] = (uint8_t)(PCI_SF | (req_len & 0x0FU));
    memcpy(&sf[1], req, req_len);
    if (send_can_frame(sock, REQ_CAN_ID, sf, 8) < 0) {
        return -1;
    }

    struct can_frame rx;
    if (recv_can_frame(sock, &rx, RX_TIMEOUT_MS) < 0) {
        return -1;
    }
    if (rx.can_dlc < 1) {
        return -1;
    }

    uint8_t pci = rx.data[0] & PCI_TYPE_MASK;
    if (pci == PCI_SF) {
        uint8_t len = rx.data[0] & 0x0FU;
        if (len == 0 || len > 7 || len > max_resp || (size_t)(len + 1) > rx.can_dlc) {
            return -1;
        }
        memcpy(resp, &rx.data[1], len);
        *resp_len = len;
        return 0;
    }

    if (pci != PCI_FF || rx.can_dlc < 8) {
        return -1;
    }

    uint16_t total_len = (uint16_t)(((rx.data[0] & 0x0FU) << 8) | rx.data[1]);
    if (total_len < 8 || total_len > max_resp) {
        return -1;
    }

    memcpy(resp, &rx.data[2], 6);
    size_t offset = 6;
    uint8_t expected_sn = 1;

    if (send_fc_cts(sock) < 0) {
        return -1;
    }

    uint64_t deadline = now_ms() + N_CR_TIMEOUT_MS;
    while (offset < total_len) {
        uint64_t now = now_ms();
        if (now >= deadline) {
            return -1;
        }
        int rem = (int)(deadline - now);
        if (recv_can_frame(sock, &rx, rem) < 0) {
            return -1;
        }
        if (rx.can_dlc < 2) {
            return -1;
        }
        if ((rx.data[0] & PCI_TYPE_MASK) != PCI_CF) {
            return -1;
        }
        uint8_t sn = rx.data[0] & 0x0FU;
        if (sn != expected_sn) {
            return -1;
        }
        expected_sn = (uint8_t)((expected_sn + 1) & 0x0FU);

        size_t copy_len = total_len - offset;
        if (copy_len > 7) {
            copy_len = 7;
        }
        if ((size_t)(copy_len + 1) > rx.can_dlc) {
            return -1;
        }
        memcpy(&resp[offset], &rx.data[1], copy_len);
        offset += copy_len;
        deadline = now_ms() + N_CR_TIMEOUT_MS;
    }

    *resp_len = total_len;
    return 0;
}

static int stmin_to_ms(uint8_t stmin) {
    if (stmin <= 0x7FU) {
        return (int)stmin;
    }
    if (stmin >= 0xF1U && stmin <= 0xF9U) {
        return 1;
    }
    return STMIN_DEFAULT_MS;
}

static int wait_for_fc(int sock, uint8_t *bs_out, int *stmin_ms_out) {
    int wait_count = 0;
    while (wait_count <= MAX_WFT_WAIT) {
        struct can_frame rx;
        if (recv_can_frame(sock, &rx, N_BS_TIMEOUT_MS) < 0) {
            return -1;
        }
        if (rx.can_dlc < 3) {
            return -1;
        }
        if ((rx.data[0] & PCI_TYPE_MASK) != PCI_FC) {
            return -1;
        }
        uint8_t fs = rx.data[0] & 0x0FU;
        if (fs == FC_CTS) {
            *bs_out = rx.data[1];
            *stmin_ms_out = stmin_to_ms(rx.data[2]);
            return 0;
        } else if (fs == FC_WAIT) {
            wait_count++;
        } else {
            return -1;
        }
    }
    return -1;
}

static int isotp_send_mf_and_recv_sf(int sock, const uint8_t *req, size_t req_len,
                                     uint8_t *resp, size_t max_resp, size_t *resp_len) {
    if (req_len < 8 || req_len > MAX_VALID_PDU_LEN) {
        return -1;
    }

    drain_rx_socket(sock);

    uint8_t ff[8] = {0};
    ff[0] = (uint8_t)(PCI_FF | ((req_len >> 8) & 0x0FU));
    ff[1] = (uint8_t)(req_len & 0xFFU);
    memcpy(&ff[2], req, 6);
    if (send_can_frame(sock, REQ_CAN_ID, ff, 8) < 0) {
        return -1;
    }

    uint8_t bs = 0;
    int stmin_ms = STMIN_DEFAULT_MS;
    if (wait_for_fc(sock, &bs, &stmin_ms) < 0) {
        return -1;
    }

    size_t offset = 6;
    uint8_t sn = 1;
    uint8_t block_sent = 0;

    while (offset < req_len) {
        uint8_t cf[8] = {0};
        cf[0] = (uint8_t)(PCI_CF | (sn & 0x0FU));
        size_t chunk = req_len - offset;
        if (chunk > 7) {
            chunk = 7;
        }
        memcpy(&cf[1], &req[offset], chunk);
        if (send_can_frame(sock, REQ_CAN_ID, cf, 8) < 0) {
            return -1;
        }

        offset += chunk;
        sn = (uint8_t)((sn + 1) & 0x0FU);
        block_sent++;

        if (offset < req_len) {
            if (bs != 0 && block_sent >= bs) {
                block_sent = 0;
                if (wait_for_fc(sock, &bs, &stmin_ms) < 0) {
                    return -1;
                }
            } else if (stmin_ms > 0) {
                sleep_ms(stmin_ms);
            }
        }
    }

    struct can_frame rx;
    if (recv_can_frame(sock, &rx, RX_TIMEOUT_MS) < 0) {
        return -1;
    }
    if (rx.can_dlc < 2 || (rx.data[0] & PCI_TYPE_MASK) != PCI_SF) {
        return -1;
    }
    uint8_t len = rx.data[0] & 0x0FU;
    if (len == 0 || len > 7 || len > max_resp || (size_t)(len + 1) > rx.can_dlc) {
        return -1;
    }
    memcpy(resp, &rx.data[1], len);
    *resp_len = len;
    return 0;
}

static void format_dtc(const uint8_t *b, char *out, size_t out_sz) {
    static const char prefix[4] = { 'P', 'C', 'B', 'U' };
    uint8_t p_idx = (uint8_t)((b[0] >> 6) & 0x03U);
    uint8_t d1 = (uint8_t)((b[0] >> 4) & 0x03U);
    uint8_t d2 = (uint8_t)(b[0] & 0x0FU);
    snprintf(out, out_sz, "%c%u%X%02X", prefix[p_idx], (unsigned)d1, (unsigned)d2, (unsigned)b[1]);
}

static int open_telemetry_udp(struct sockaddr_in *dest) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(dest, 0, sizeof(*dest));
    dest->sin_family = AF_INET;
    dest->sin_port = htons(TELEMETRY_UDP_PORT);
    if (inet_pton(AF_INET, TELEMETRY_UDP_IP, &dest->sin_addr) != 1) {
        close(fd);
        return -1;
    }
    return fd;
}

static void send_scanner_telemetry(int udp_fd, const struct sockaddr_in *dest,
                                   bool ok, const char *vin,
                                   const char dtcs[TEST_DTC_COUNT][8]) {
    if (udp_fd < 0) {
        return;
    }
    char buf[512];
    int len;
    uint64_t ts = now_ms();
    if (ok) {
        len = snprintf(buf, sizeof(buf),
                       "{\"type\":\"scanner\",\"ts\":%llu,\"status\":\"OK\","
                       "\"vin\":\"%s\",\"dtcs\":[\"%s\",\"%s\",\"%s\",\"%s\"]}\n",
                       (unsigned long long)ts, vin,
                       dtcs[0], dtcs[1], dtcs[2], dtcs[3]);
    } else {
        len = snprintf(buf, sizeof(buf),
                       "{\"type\":\"scanner\",\"ts\":%llu,\"status\":\"SICK\","
                       "\"vin\":\"\",\"dtcs\":[]}\n",
                       (unsigned long long)ts);
    }
    if (len > 0 && (size_t)len < sizeof(buf)) {
        (void)sendto(udp_fd, buf, (size_t)len, 0,
                     (const struct sockaddr *)dest, sizeof(*dest));
    }
}

static int run_diagnostic_cycle(int sock, int udp_fd, const struct sockaddr_in *udp_dest) {
    uint8_t resp[MAX_VALID_PDU_LEN];
    size_t resp_len = 0;

    /* 1. Read DTCs: 0x19 0x02 0x09 */
    const uint8_t dtc_req[3] = { UDS_SID_READ_DTC, 0x02U, 0x09U };
    if (isotp_send_sf_and_recv(sock, dtc_req, sizeof(dtc_req), resp, sizeof(resp), &resp_len) < 0) {
        return -1;
    }
    if (resp_len != TEST_DTC_RESP_LEN ||
        resp[0] != (uint8_t)(UDS_SID_READ_DTC + UDS_POS_RESP_OFFSET) ||
        resp[1] != 0x02U || resp[2] != 0xFFU) {
        return -1;
    }

    char dtcs[TEST_DTC_COUNT][8];
    for (int i = 0; i < TEST_DTC_COUNT; i++) {
        format_dtc(&resp[3 + i * 3], dtcs[i], sizeof(dtcs[i]));
    }

    /* 2. Read VIN: 0x22 0xF1 0x90 */
    const uint8_t vin_req[3] = { UDS_SID_READ_DID, 0xF1U, 0x90U };
    if (isotp_send_sf_and_recv(sock, vin_req, sizeof(vin_req), resp, sizeof(resp), &resp_len) < 0) {
        return -1;
    }
    if (resp_len != TEST_VIN_RESP_LEN ||
        resp[0] != (uint8_t)(UDS_SID_READ_DID + UDS_POS_RESP_OFFSET) ||
        resp[1] != 0xF1U || resp[2] != 0x90U) {
        return -1;
    }
    if (memcmp(&resp[3], TEST_VIN_STR, TEST_VIN_LEN) != 0) {
        return -1;
    }

    char vin[TEST_VIN_LEN + 1];
    memcpy(vin, &resp[3], TEST_VIN_LEN);
    vin[TEST_VIN_LEN] = '\0';

    /* 3. Multi-frame Write: 0x2E 0xF1 0x99 + 15 payload bytes (18 bytes total) */
    uint8_t write_req[TEST_WRITE_REQ_LEN];
    write_req[0] = UDS_SID_WRITE_DID;
    write_req[1] = 0xF1U;
    write_req[2] = 0x99U;
    for (size_t i = 3; i < TEST_WRITE_REQ_LEN; i++) {
        write_req[i] = (uint8_t)(i - 2);
    }
    if (isotp_send_mf_and_recv_sf(sock, write_req, sizeof(write_req), resp, sizeof(resp), &resp_len) < 0) {
        return -1;
    }
    if (resp_len != TEST_WRITE_RESP_LEN ||
        resp[0] != (uint8_t)(UDS_SID_WRITE_DID + UDS_POS_RESP_OFFSET) ||
        resp[1] != 0xF1U || resp[2] != 0x99U) {
        return -1;
    }

    printf(ANSI_GREEN "[SCANNER OK] VIN: %s | Active DTCs (%d): %s, %s, %s, %s" ANSI_RESET "\n",
           vin, TEST_DTC_COUNT, dtcs[0], dtcs[1], dtcs[2], dtcs[3]);
    fflush(stdout);
    send_scanner_telemetry(udp_fd, udp_dest, true, vin, dtcs);
    return 0;
}

int main(int argc, char **argv) {
    bool once = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--once") == 0) {
            once = true;
        } else {
            fprintf(stderr, "Usage: %s [--once]\n", argv[0]);
            return 1;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    struct sockaddr_in udp_dest;
    int udp_fd = open_telemetry_udp(&udp_dest);

    int sock = open_can_socket(CAN_IFACE);
    if (sock < 0) {
        printf(ANSI_RED "[SCANNER FAIL - VEHICLE SICK] Diagnostic Denied / DTCs Concealed (0 Faults Read)" ANSI_RESET "\n");
        send_scanner_telemetry(udp_fd, &udp_dest, false, "", NULL);
        if (udp_fd >= 0) {
            close(udp_fd);
        }
        return 1;
    }

    int exit_code = 0;
    do {
        if (run_diagnostic_cycle(sock, udp_fd, &udp_dest) < 0) {
            printf(ANSI_RED "[SCANNER FAIL - VEHICLE SICK] Diagnostic Denied / DTCs Concealed (0 Faults Read)" ANSI_RESET "\n");
            fflush(stdout);
            send_scanner_telemetry(udp_fd, &udp_dest, false, "", NULL);
            exit_code = 1;
            if (once) {
                break;
            }
        } else {
            exit_code = 0;
            if (once) {
                break;
            }
        }
        sleep_ms(POLL_INTERVAL_MS);
    } while (g_running);

    if (udp_fd >= 0) {
        close(udp_fd);
    }
    close(sock);
    return exit_code;
}
