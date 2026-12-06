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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    MODE_VULNERABLE = 0,
    MODE_PROTOCOL   = 1,
    MODE_ML         = 2
} ecu_mode_t;

typedef enum {
    RX_IDLE = 0,
    RX_ACTIVE
} rx_state_t;

typedef enum {
    TX_IDLE = 0,
    TX_WAIT_FC,
    TX_SENDING_CF
} tx_state_t;

#define WINDOW_CAP 256

typedef struct {
    uint64_t timestamps_ms[WINDOW_CAP];
    size_t head;
    size_t count;
    int congestion_active;
    uint64_t last_alert_ms;
} flood_detector_t;

typedef struct {
    rx_state_t state;
    uint8_t buf[4096];
    uint16_t expected_len;
    uint16_t received_len;
    uint8_t expected_sn;
    uint64_t last_activity_ms;
} isotp_rx_t;

typedef struct {
    tx_state_t state;
    uint8_t buf[MAX_VALID_PDU_LEN];
    uint16_t total_len;
    uint16_t sent_len;
    uint8_t next_sn;
    uint8_t bs;
    uint8_t bs_counter;
    uint32_t stmin_ms;
    uint32_t wft_count;
    int fc_locked;
    uint64_t last_tx_ms;
    uint64_t fc_wait_start_ms;
} isotp_tx_t;

static volatile sig_atomic_t g_running = 1;
static FILE *g_csv_file = NULL;
static ecu_mode_t g_mode = MODE_VULNERABLE;
static int g_telem_sock = -1;
static struct sockaddr_in g_telem_addr;
static int g_comm_muted = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t now_ms(void) {
    return now_ns() / 1000000ULL;
}

static const char *mode_str(void) {
    switch (g_mode) {
        case MODE_PROTOCOL: return "protocol";
        case MODE_ML:       return "ml";
        default:            return "vulnerable";
    }
}

static const char *pci_str(uint8_t pci_nibble) {
    switch (pci_nibble) {
        case PCI_SF: return "SF";
        case PCI_FF: return "FF";
        case PCI_CF: return "CF";
        case PCI_FC: return "FC";
        default:     return "OTHER";
    }
}

static void log_csv(const char *event_type, const char *attack_id,
                    uint64_t overhead_us, const char *status) {
    if (!g_csv_file) {
        return;
    }
    fprintf(g_csv_file, "%llu,%s,%s,%s,%llu,%s\n",
            (unsigned long long)now_ms(),
            mode_str(),
            event_type,
            attack_id,
            (unsigned long long)overhead_us,
            status);
    fflush(g_csv_file);
}

static void send_telemetry_udp(const struct can_frame *frame, const char *verdict,
                               const char *reason, double lat_us) {
    if (g_telem_sock < 0) {
        return;
    }

    char hex[25];
    size_t pos = 0;
    uint8_t dlc = frame->can_dlc <= 8 ? frame->can_dlc : 8;
    for (uint8_t i = 0; i < dlc && pos + 2 < sizeof(hex); i++) {
        snprintf(&hex[pos], sizeof(hex) - pos, "%02X", frame->data[i]);
        pos += 2;
    }
    hex[pos] = '\0';

    uint8_t pci = (dlc >= 1) ? (frame->data[0] & PCI_TYPE_MASK) : 0xFFU;
    char msg[512];
    int n = snprintf(msg, sizeof(msg),
                     "{\"ts\":%llu,\"mode\":\"%s\",\"id\":\"0x%03X\",\"pci\":\"%s\","
                     "\"dlc\":%u,\"data\":\"%s\",\"verdict\":\"%s\",\"reason\":\"%s\",\"lat_us\":%.1f}\n",
                     (unsigned long long)now_ms(),
                     mode_str(),
                     (unsigned int)(frame->can_id & CAN_SFF_MASK),
                     pci_str(pci),
                     (unsigned int)dlc,
                     hex,
                     verdict,
                     reason,
                     lat_us);
    if (n > 0) {
        sendto(g_telem_sock, msg, (size_t)n, 0,
               (struct sockaddr *)&g_telem_addr, sizeof(g_telem_addr));
    }
}

static int send_can_frame(int sock, uint32_t can_id, const uint8_t data[8]) {
    if (g_mode == MODE_VULNERABLE && g_comm_muted) {
        return 0;
    }
    struct can_frame frame;
    memset(&frame, 0, sizeof(frame));
    frame.can_id = can_id;
    frame.can_dlc = 8;
    memcpy(frame.data, data, 8);

    ssize_t n = write(sock, &frame, sizeof(frame));
    return (n == (ssize_t)sizeof(frame)) ? 0 : -1;
}

static void send_fc_cts(int sock, uint8_t bs, uint8_t stmin) {
    uint8_t data[8] = {0};
    data[0] = (uint8_t)(PCI_FC | FC_CTS);
    data[1] = bs;
    data[2] = stmin;
    send_can_frame(sock, RESP_CAN_ID, data);
}

static void start_tx_pdu(int sock, isotp_tx_t *tx, const uint8_t *payload, uint16_t len) {
    if (len <= 7) {
        uint8_t data[8] = {0};
        data[0] = (uint8_t)(PCI_SF | (len & 0x0FU));
        memcpy(&data[1], payload, len);
        send_can_frame(sock, RESP_CAN_ID, data);
        tx->state = TX_IDLE;
        log_csv("TX_SF", "NONE", 0, "OK");
        return;
    }

    if (len > MAX_VALID_PDU_LEN) {
        return;
    }

    memcpy(tx->buf, payload, len);
    tx->total_len = len;
    tx->sent_len = 6;
    tx->next_sn = 1;
    tx->bs = 0;
    tx->bs_counter = 0;
    tx->stmin_ms = STMIN_DEFAULT_MS;
    tx->wft_count = 0;
    tx->fc_locked = 0;

    uint8_t ff[8] = {0};
    ff[0] = (uint8_t)(PCI_FF | ((len >> 8) & 0x0FU));
    ff[1] = (uint8_t)(len & 0xFFU);
    memcpy(&ff[2], payload, 6);
    send_can_frame(sock, RESP_CAN_ID, ff);

    tx->state = TX_WAIT_FC;
    tx->fc_wait_start_ms = now_ms();
    tx->last_tx_ms = tx->fc_wait_start_ms;
}

static void handle_uds_request(int sock, isotp_tx_t *tx, const uint8_t *pdu, uint16_t len) {
    if (len == 0) {
        return;
    }

    /* 1. Read VIN: 0x22 0xF1 0x90 */
    if (len >= 3 && pdu[0] == UDS_SID_READ_DID && pdu[1] == 0xF1U && pdu[2] == 0x90U) {
        uint8_t resp[TEST_VIN_RESP_LEN];
        resp[0] = (uint8_t)(UDS_SID_READ_DID + UDS_POS_RESP_OFFSET);
        resp[1] = 0xF1U;
        resp[2] = 0x90U;
        memcpy(&resp[3], TEST_VIN_STR, TEST_VIN_LEN);
        start_tx_pdu(sock, tx, resp, TEST_VIN_RESP_LEN);
        return;
    }

    /* 2. Read DTCs: 0x19 0x02 0x09 */
    if (len >= 3 && pdu[0] == UDS_SID_READ_DTC && pdu[1] == 0x02U && pdu[2] == 0x09U) {
        static const uint8_t dtc_resp[TEST_DTC_RESP_LEN] = {
            (uint8_t)(UDS_SID_READ_DTC + UDS_POS_RESP_OFFSET), 0x02U, 0xFFU,
            0x03U, 0x00U, 0x09U,
            0x04U, 0x20U, 0x09U,
            0xC1U, 0x00U, 0x09U,
            0x40U, 0x34U, 0x09U
        };
        start_tx_pdu(sock, tx, dtc_resp, TEST_DTC_RESP_LEN);
        return;
    }

    /* 3. Multi-frame Write: 0x2E 0xF1 0x99 + 15 bytes */
    if (len == TEST_WRITE_REQ_LEN && pdu[0] == UDS_SID_WRITE_DID &&
        pdu[1] == 0xF1U && pdu[2] == 0x99U) {
        uint8_t resp[TEST_WRITE_RESP_LEN] = {
            (uint8_t)(UDS_SID_WRITE_DID + UDS_POS_RESP_OFFSET), 0xF1U, 0x99U
        };
        start_tx_pdu(sock, tx, resp, TEST_WRITE_RESP_LEN);
        return;
    }

    /* 4. Zero-Day A9 in vulnerable mode: 0x10 0x02 (ProgrammingSession Reset) & 0x28 0x03 0x01 (DisableRxAndTx) */
    if (g_mode == MODE_VULNERABLE) {
        if (len >= 2 && pdu[0] == 0x10U && pdu[1] == 0x02U) {
            tx->state = TX_IDLE;
            log_csv("VULN_HIT", "A9", 0, "SESSION_RESET");
            return;
        }
        if (len >= 3 && pdu[0] == 0x28U && pdu[1] == 0x03U && pdu[2] == 0x01U) {
            g_comm_muted = 1;
            log_csv("VULN_HIT", "A9", 0, "COMM_DISABLED");
            return;
        }
    }

    uint8_t nrc[3] = {UDS_NEG_RESP_SID, pdu[0], 0x11U};
    start_tx_pdu(sock, tx, nrc, 3);
}

static size_t update_flood_detector(flood_detector_t *fd, uint64_t ts_ms) {
    fd->timestamps_ms[fd->head] = ts_ms;
    fd->head = (fd->head + 1) % WINDOW_CAP;
    if (fd->count < WINDOW_CAP) {
        fd->count++;
    }

    size_t in_window = 0;
    for (size_t i = 0; i < fd->count; i++) {
        if (ts_ms - fd->timestamps_ms[i] <= FLOOD_WINDOW_MS) {
            in_window++;
        }
    }

    if (in_window > FLOOD_MAX_FRAMES) {
        if (!fd->congestion_active || (ts_ms - fd->last_alert_ms >= 200)) {
            fd->congestion_active = 1;
            fd->last_alert_ms = ts_ms;
            if (g_mode == MODE_PROTOCOL) {
                log_csv("IDS_ALERT", "A8", 0, "CONGESTION_EXTENDED");
            }
        }
    } else if (fd->congestion_active && in_window <= (FLOOD_MAX_FRAMES / 2)) {
        fd->congestion_active = 0;
    }

    return in_window;
}

static uint32_t decode_stmin_ms(uint8_t stmin_raw) {
    if (stmin_raw <= 0x7FU) {
        return stmin_raw;
    }
    if (stmin_raw >= 0xF1U && stmin_raw <= 0xF9U) {
        return 1;
    }
    return STMIN_DEFAULT_MS;
}

static void process_rx_sf(int sock, isotp_rx_t *rx, isotp_tx_t *tx,
                          const struct can_frame *frame, uint64_t t_start_ns) {
    uint8_t sf_len = frame->data[0] & 0x0FU;
    if (sf_len == 0 || sf_len > 7 || sf_len > frame->can_dlc - 1) {
        return;
    }

    if (rx->state == RX_ACTIVE) {
        if (g_mode == MODE_PROTOCOL) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A6", (uint64_t)lat_us, "DROPPED_SF");
            send_telemetry_udp(frame, "DROP", "A6_RX_SESSION_LOCKED", lat_us);
            return;
        } else if (g_mode == MODE_VULNERABLE) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("VULN_HIT", "A6", (uint64_t)lat_us, "OVERWRITTEN");
            rx->state = RX_IDLE;
        } else {
            rx->state = RX_IDLE;
        }
    }

    handle_uds_request(sock, tx, &frame->data[1], sf_len);
    send_telemetry_udp(frame, "PASS", "OK", (double)(now_ns() - t_start_ns) / 1000.0);
}

static void process_rx_ff(int sock, isotp_rx_t *rx,
                          const struct can_frame *frame, uint64_t t_start_ns) {
    uint16_t ff_len = (uint16_t)(((frame->data[0] & 0x0FU) << 8) | frame->data[1]);

    if (g_mode == MODE_PROTOCOL) {
        if (rx->state == RX_ACTIVE) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A6", (uint64_t)lat_us, "DROPPED_FF");
            send_telemetry_udp(frame, "DROP", "A6_RX_SESSION_LOCKED", lat_us);
            return;
        }
        if (ff_len > MAX_VALID_PDU_LEN || ff_len < 8) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A4", (uint64_t)lat_us, "REJECTED_FF_LEN");
            send_telemetry_udp(frame, "DROP", "A4_FF_LEN_BOUNDS", lat_us);
            return;
        }
    } else if (g_mode == MODE_VULNERABLE) {
        if (rx->state == RX_ACTIVE) {
            log_csv("VULN_HIT", "A6", 0, "OVERWRITTEN");
        }
        if (ff_len > MAX_VALID_PDU_LEN) {
            log_csv("VULN_HIT", "A4", 0, "OVERSIZED_ALLOC");
        }
    }

    if (ff_len > sizeof(rx->buf)) {
        ff_len = sizeof(rx->buf);
    }

    rx->state = RX_ACTIVE;
    rx->expected_len = ff_len;
    rx->received_len = 6;
    rx->expected_sn = 1;
    rx->last_activity_ms = now_ms();
    memcpy(rx->buf, &frame->data[2], 6);

    send_fc_cts(sock, 0, STMIN_DEFAULT_MS);
    send_telemetry_udp(frame, "PASS", "OK", (double)(now_ns() - t_start_ns) / 1000.0);
}

static void process_rx_cf(int sock, isotp_rx_t *rx, isotp_tx_t *tx,
                          const struct can_frame *frame, uint64_t t_start_ns) {
    if (rx->state != RX_ACTIVE) {
        send_telemetry_udp(frame, "PASS", "IDLE_CF", (double)(now_ns() - t_start_ns) / 1000.0);
        return;
    }

    uint8_t sn = frame->data[0] & 0x0FU;
    if (sn != rx->expected_sn) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_PROTOCOL) {
            log_csv("BLOCKED", "A5", (uint64_t)lat_us, "QUARANTINED_CF");
            send_telemetry_udp(frame, "DROP", "A5_SN_MISMATCH", lat_us);
            return;
        } else if (g_mode == MODE_VULNERABLE) {
            log_csv("VULN_HIT", "A5", (uint64_t)lat_us, "RX_ABORTED");
            rx->state = RX_IDLE;
            send_telemetry_udp(frame, "PASS", "A5_VULN_ABORT", lat_us);
            return;
        } else {
            return;
        }
    }

    uint16_t rem = rx->expected_len - rx->received_len;
    uint16_t copy_len = (rem > 7) ? 7 : rem;
    memcpy(&rx->buf[rx->received_len], &frame->data[1], copy_len);
    rx->received_len += copy_len;
    rx->expected_sn = (uint8_t)((rx->expected_sn + 1) & 0x0FU);
    rx->last_activity_ms = now_ms();

    if (rx->received_len >= rx->expected_len) {
        rx->state = RX_IDLE;
        log_csv("RX_COMPLETE", "NONE", 0, "OK");
        handle_uds_request(sock, tx, rx->buf, rx->expected_len);
    }
    send_telemetry_udp(frame, "PASS", "OK", (double)(now_ns() - t_start_ns) / 1000.0);
}

static void process_rx_fc(isotp_tx_t *tx, const struct can_frame *frame, uint64_t t_start_ns) {
    if (tx->state != TX_WAIT_FC && tx->state != TX_SENDING_CF) {
        send_telemetry_udp(frame, "PASS", "IDLE_FC", (double)(now_ns() - t_start_ns) / 1000.0);
        return;
    }

    uint8_t fs = frame->data[0] & 0x0FU;
    uint8_t bs = frame->data[1];
    uint8_t stmin_raw = frame->data[2];

    if (fs > FC_OVFLW) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_PROTOCOL) {
            log_csv("BLOCKED", "A7", (uint64_t)lat_us, "DROPPED_RESERVED_FC");
            send_telemetry_udp(frame, "DROP", "A7_RESERVED_FC_FS", lat_us);
            return;
        } else if (g_mode == MODE_VULNERABLE) {
            log_csv("VULN_HIT", "A7", (uint64_t)lat_us, "TX_ABORTED");
            tx->state = TX_IDLE;
            send_telemetry_udp(frame, "PASS", "A7_VULN_ABORT", lat_us);
            return;
        }
    }

    if (fs == FC_OVFLW) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_PROTOCOL) {
            log_csv("BLOCKED", "A3", (uint64_t)lat_us, "IGNORED_OVFLW");
            send_telemetry_udp(frame, "DROP", "A3_SPOOFED_OVFLW", lat_us);
            return;
        } else if (g_mode == MODE_VULNERABLE) {
            log_csv("VULN_HIT", "A3", (uint64_t)lat_us, "TX_ABORTED");
            tx->state = TX_IDLE;
            send_telemetry_udp(frame, "PASS", "A3_VULN_ABORT", lat_us);
            return;
        }
    }

    if (fs == FC_WAIT) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_PROTOCOL) {
            tx->wft_count++;
            if (tx->wft_count > MAX_WFT_WAIT) {
                log_csv("BLOCKED", "A2", (uint64_t)lat_us, "WFTMAX_EXCEEDED");
                tx->state = TX_IDLE;
                send_telemetry_udp(frame, "DROP", "A2_WFTMAX_EXCEEDED", lat_us);
                return;
            }
            tx->fc_wait_start_ms = now_ms();
        } else if (g_mode == MODE_VULNERABLE) {
            tx->wft_count++;
            log_csv("VULN_HIT", "A2", (uint64_t)lat_us, "WAIT_EXTENDED");
            tx->fc_wait_start_ms = now_ms();
        }
        send_telemetry_udp(frame, "PASS", "FC_WAIT", lat_us);
        return;
    }

    /* FC_CTS */
    if (g_mode == MODE_PROTOCOL && tx->fc_locked) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        log_csv("BLOCKED", "A1", (uint64_t)lat_us, "DROPPED_SPOOFED_FC");
        send_telemetry_udp(frame, "DROP", "A1_FC_LOCKED", lat_us);
        return;
    }

    uint32_t stmin = decode_stmin_ms(stmin_raw);
    if (g_mode == MODE_PROTOCOL) {
        if (stmin > STMIN_CLAMP_MAX_MS) {
            stmin = STMIN_CLAMP_MAX_MS;
        }
        tx->fc_locked = 1;
    } else if (g_mode == MODE_VULNERABLE && bs == 1 && stmin_raw == 127) {
        log_csv("VULN_HIT", "A1", 0, "ACCEPTED_SPOOFED_FC");
    }

    tx->bs = bs;
    tx->bs_counter = 0;
    tx->stmin_ms = stmin;
    tx->wft_count = 0;
    tx->state = TX_SENDING_CF;
    tx->last_tx_ms = 0;
    send_telemetry_udp(frame, "PASS", "OK", (double)(now_ns() - t_start_ns) / 1000.0);
}

static void step_tx_and_timeouts(int sock, isotp_rx_t *rx, isotp_tx_t *tx,
                                 const flood_detector_t *fd) {
    uint64_t now = now_ms();
    uint32_t ext = (g_mode == MODE_PROTOCOL && fd->congestion_active) ? CONGESTION_EXT_MS : 0;

    if (rx->state == RX_ACTIVE && (now - rx->last_activity_ms) > (N_CR_TIMEOUT_MS + ext)) {
        rx->state = RX_IDLE;
    }

    if (tx->state == TX_WAIT_FC && (now - tx->fc_wait_start_ms) > (N_BS_TIMEOUT_MS + ext)) {
        tx->state = TX_IDLE;
    }

    if (tx->state == TX_SENDING_CF && (now - tx->last_tx_ms) >= tx->stmin_ms) {
        uint8_t cf[8] = {0};
        uint16_t rem = tx->total_len - tx->sent_len;
        uint16_t chunk = (rem > 7) ? 7 : rem;

        cf[0] = (uint8_t)(PCI_CF | (tx->next_sn & 0x0FU));
        memcpy(&cf[1], &tx->buf[tx->sent_len], chunk);
        send_can_frame(sock, RESP_CAN_ID, cf);

        tx->sent_len += chunk;
        tx->next_sn = (uint8_t)((tx->next_sn + 1) & 0x0FU);
        tx->last_tx_ms = now;
        tx->bs_counter++;

        if (tx->sent_len >= tx->total_len) {
            tx->state = TX_IDLE;
            log_csv("TX_COMPLETE", "NONE", 0, "OK");
        } else if (tx->bs > 0 && tx->bs_counter >= tx->bs) {
            tx->state = TX_WAIT_FC;
            tx->fc_wait_start_ms = now;
        }
    }
}

static int open_can_socket(const char *ifname) {
    int sock = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (sock < 0) {
        perror("socket(PF_CAN)");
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

static int open_udp_control_socket(uint16_t port) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket(UDP control)");
        return -1;
    }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind(UDP control)");
        close(sock);
        return -1;
    }
    return sock;
}

static void handle_control_msg(int ctrl_sock) {
    char buf[64];
    ssize_t n = recvfrom(ctrl_sock, buf, sizeof(buf) - 1, 0, NULL, NULL);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';
    for (ssize_t i = n - 1; i >= 0; i--) {
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ') {
            buf[i] = '\0';
        } else {
            break;
        }
    }

    if (strcmp(buf, "vulnerable") == 0) {
        g_mode = MODE_VULNERABLE;
        g_comm_muted = 0;
        printf("[ECU] Live mode switched -> vulnerable\n");
    } else if (strcmp(buf, "protocol") == 0) {
        g_mode = MODE_PROTOCOL;
        g_comm_muted = 0;
        printf("[ECU] Live mode switched -> protocol\n");
    } else if (strcmp(buf, "ml") == 0) {
        g_mode = MODE_ML;
        g_comm_muted = 0;
        printf("[ECU] Live mode switched -> ml\n");
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s --mode <vulnerable|protocol|ml> [--log <metrics.csv>]\n", prog);
}

int main(int argc, char **argv) {
    const char *log_path = NULL;
    int mode_set = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "vulnerable") == 0) {
                g_mode = MODE_VULNERABLE;
                mode_set = 1;
            } else if (strcmp(argv[i], "protocol") == 0) {
                g_mode = MODE_PROTOCOL;
                mode_set = 1;
            } else if (strcmp(argv[i], "ml") == 0) {
                g_mode = MODE_ML;
                mode_set = 1;
            } else {
                print_usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!mode_set) {
        print_usage(argv[0]);
        return 1;
    }

    if (log_path) {
        g_csv_file = fopen(log_path, "w");
        if (!g_csv_file) {
            perror("fopen(--log)");
            return 1;
        }
        fprintf(g_csv_file, "timestamp_ms,mode,event_type,attack_id,proc_overhead_us,status\n");
        fflush(g_csv_file);
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    int sock = open_can_socket(CAN_IFACE);
    if (sock < 0) {
        if (g_csv_file) fclose(g_csv_file);
        return 1;
    }

    int ctrl_sock = open_udp_control_socket(CONTROL_UDP_PORT);

    g_telem_sock = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&g_telem_addr, 0, sizeof(g_telem_addr));
    g_telem_addr.sin_family = AF_INET;
    g_telem_addr.sin_port = htons(TELEMETRY_UDP_PORT);
    inet_pton(AF_INET, TELEMETRY_UDP_IP, &g_telem_addr.sin_addr);

    printf("[ECU] 2021 Elantra CN7 simulator started on %s (mode=%s, RX=0x%03X, TX=0x%03X)\n",
           CAN_IFACE, mode_str(), REQ_CAN_ID, RESP_CAN_ID);

    isotp_rx_t rx;
    isotp_tx_t tx;
    flood_detector_t fd;
    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    memset(&fd, 0, sizeof(fd));

    uint64_t last_frame_ns = 0;
    struct pollfd pfds[2];
    pfds[0].fd = sock;
    pfds[0].events = POLLIN;
    pfds[1].fd = ctrl_sock;
    pfds[1].events = POLLIN;
    nfds_t nfds = (ctrl_sock >= 0) ? 2 : 1;

    while (g_running) {
        int ret = poll(pfds, nfds, 5);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        if (nfds == 2 && (pfds[1].revents & POLLIN)) {
            handle_control_msg(ctrl_sock);
        }

        if (pfds[0].revents & POLLIN) {
            struct can_frame frame;
            ssize_t n = read(sock, &frame, sizeof(frame));
            if (n == (ssize_t)sizeof(frame)) {
                uint64_t t_start_ns = now_ns();
                uint32_t iat_us = (last_frame_ns == 0) ? 1000U :
                                  (uint32_t)((t_start_ns - last_frame_ns) / 1000ULL);
                last_frame_ns = t_start_ns;

                size_t win_freq = update_flood_detector(&fd, t_start_ns / 1000000ULL);
                uint32_t cid = frame.can_id & CAN_SFF_MASK;

                if (g_mode == MODE_PROTOCOL && win_freq > FLOOD_MAX_FRAMES && cid != REQ_CAN_ID) {
                    double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
                    send_telemetry_udp(&frame, "DROP", "A8_FLOOD_RATE_LIMIT", lat_us);
                    step_tx_and_timeouts(sock, &rx, &tx, &fd);
                    continue;
                }

                if (g_mode == MODE_ML) {
                    uint8_t pci_nib = (frame.can_dlc >= 1) ? (frame.data[0] & PCI_TYPE_MASK) : 0;
                    iso_features_t feat;
                    memset(&feat, 0, sizeof(feat));
                    feat.can_id = cid;
                    feat.dlc = frame.can_dlc;
                    feat.pci_type = (uint8_t)(pci_nib >> 4);
                    feat.iat_us = iat_us;
                    feat.win_freq_50ms = (uint16_t)win_freq;
                    if (pci_nib == PCI_SF && frame.can_dlc >= 2) {
                        feat.declared_len = frame.data[0] & 0x0FU;
                        feat.uds_sid = frame.data[1];
                    } else if (pci_nib == PCI_FF && frame.can_dlc >= 3) {
                        feat.declared_len = (uint16_t)(((frame.data[0] & 0x0FU) << 8) | frame.data[1]);
                        feat.uds_sid = frame.data[2];
                    } else if (pci_nib == PCI_CF && frame.can_dlc >= 1 && rx.state == RX_ACTIVE) {
                        feat.sn_delta = (int8_t)((frame.data[0] & 0x0FU) - rx.expected_sn);
                    } else if (pci_nib == PCI_FC && frame.can_dlc >= 1) {
                        feat.fc_status = frame.data[0] & 0x0FU;
                    }

                    int ml_drop = 0;
                    int ml_sock = socket(AF_UNIX, SOCK_STREAM, 0);
                    if (ml_sock >= 0) {
                        struct sockaddr_un un_addr;
                        memset(&un_addr, 0, sizeof(un_addr));
                        un_addr.sun_family = AF_UNIX;
                        snprintf(un_addr.sun_path, sizeof(un_addr.sun_path), "%s", ML_SOCK_PATH);
                        if (connect(ml_sock, (struct sockaddr *)&un_addr, sizeof(un_addr)) == 0) {
                            char qbuf[256];
                            int qlen = snprintf(qbuf, sizeof(qbuf),
                                "{\"can_id\":%u,\"dlc\":%u,\"pci_type\":%u,\"declared_len\":%u,"
                                "\"sn_delta\":%d,\"fc_status\":%u,\"uds_sid\":%u,"
                                "\"iat_us\":%u,\"win_freq_50ms\":%u}\n",
                                feat.can_id, feat.dlc, feat.pci_type, feat.declared_len,
                                (int)feat.sn_delta, feat.fc_status, feat.uds_sid,
                                feat.iat_us, feat.win_freq_50ms);
                            if (qlen > 0 && write(ml_sock, qbuf, (size_t)qlen) > 0) {
                                char rbuf[128];
                                ssize_t rn = read(ml_sock, rbuf, sizeof(rbuf) - 1);
                                if (rn > 0) {
                                    rbuf[rn] = '\0';
                                    if (strstr(rbuf, "DROP") != NULL) {
                                        ml_drop = 1;
                                    }
                                }
                            }
                        }
                        close(ml_sock);
                    }

                    if (ml_drop) {
                        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
                        log_csv("BLOCKED", "ML_ANOMALY", (uint64_t)lat_us, "ML_DROP");
                        send_telemetry_udp(&frame, "DROP", "ML_ANOMALY_SCORE", lat_us);
                        step_tx_and_timeouts(sock, &rx, &tx, &fd);
                        continue;
                    }
                }

                if (cid == REQ_CAN_ID && frame.can_dlc >= 1) {
                    uint8_t pci = frame.data[0] & PCI_TYPE_MASK;
                    switch (pci) {
                        case PCI_SF:
                            process_rx_sf(sock, &rx, &tx, &frame, t_start_ns);
                            break;
                        case PCI_FF:
                            process_rx_ff(sock, &rx, &frame, t_start_ns);
                            break;
                        case PCI_CF:
                            process_rx_cf(sock, &rx, &tx, &frame, t_start_ns);
                            break;
                        case PCI_FC:
                            process_rx_fc(&tx, &frame, t_start_ns);
                            break;
                        default:
                            break;
                    }
                }
            }
        }

        step_tx_and_timeouts(sock, &rx, &tx, &fd);
    }

    printf("[ECU] Shutting down...\n");
    close(sock);
    if (ctrl_sock >= 0) close(ctrl_sock);
    if (g_telem_sock >= 0) close(g_telem_sock);
    if (g_csv_file) fclose(g_csv_file);
    return 0;
}
