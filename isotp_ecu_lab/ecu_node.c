#define _DEFAULT_SOURCE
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
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    MODE_UNPROTECTED = 0,
    MODE_ELANTRA     = 1,
    MODE_FSM         = 2,
    MODE_ML          = 3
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
static ecu_mode_t g_mode = MODE_UNPROTECTED;
static int g_telem_sock = -1;
static struct sockaddr_in g_telem_addr;
static int g_comm_muted = 0;
static uint64_t g_ecu_silenced_until_ms = 0;
static FILE *g_capture_csv = NULL;
static double g_last_ml_score = 0.0;
static char g_last_ml_phase[16] = "WARMUP";
static int g_last_ml_learned = 0;
static double g_cur_iat_us = 1000.0;
static size_t g_cur_bus_density = 1;
static double g_cur_entropy = 0.0;

/* Exact -p*log2(p) for p = count/8, count in 0..8 */
static const double ENTROPY_TERM[9] = {
    0.0,
    0.375,
    0.5,
    0.5306390622295664,
    0.5,
    0.4237949406953986,
    0.3112781244591328,
    0.1685644431995964,
    0.0
};

static double compute_payload_entropy(const uint8_t *data, uint8_t dlc) {
    uint8_t counts[256] = {0};
    uint8_t padded[8] = {0};
    uint8_t len = (dlc <= 8) ? dlc : 8;
    for (uint8_t i = 0; i < len; i++) {
        padded[i] = data[i];
    }
    for (int i = 0; i < 8; i++) {
        counts[padded[i]]++;
    }
    double h = 0.0;
    for (int i = 0; i < 8; i++) {
        uint8_t b = padded[i];
        if (counts[b] > 0) {
            h += ENTROPY_TERM[counts[b]];
            counts[b] = 0;
        }
    }
    return h;
}

#define MAX_TRACKED_IDS 16
#define ID_IAT_WIN 20
#define ID_SWITCH_WIN 10

typedef struct {
    int used;
    uint32_t can_id;
    uint64_t last_ns;
    double iat_win[ID_IAT_WIN];
    size_t iat_head;
    size_t iat_count;
    uint8_t prev_data[8];
    int has_prev_data;
} id_tracker_t;

typedef struct {
    id_tracker_t ids[MAX_TRACKED_IDS];
    uint32_t switch_hist[ID_SWITCH_WIN];
    size_t switch_head;
    size_t switch_count;
} behavior_ctx_t;

static id_tracker_t *get_id_tracker(behavior_ctx_t *ctx, uint32_t can_id) {
    for (int i = 0; i < MAX_TRACKED_IDS; i++) {
        if (ctx->ids[i].used && ctx->ids[i].can_id == can_id) {
            return &ctx->ids[i];
        }
    }
    for (int i = 0; i < MAX_TRACKED_IDS; i++) {
        if (!ctx->ids[i].used) {
            memset(&ctx->ids[i], 0, sizeof(ctx->ids[i]));
            ctx->ids[i].used = 1;
            ctx->ids[i].can_id = can_id;
            return &ctx->ids[i];
        }
    }
    return &ctx->ids[0];
}

static void compute_behavior_features(behavior_ctx_t *ctx, const struct can_frame *frame,
                                      uint64_t t_now_ns, double bus_iat_us, size_t bus_density,
                                      double *out_iat_us, double *out_iat_ratio,
                                      double *out_entropy, double *out_byte_delta,
                                      double *out_id_switch_rate) {
    uint32_t cid = frame->can_id & CAN_SFF_MASK;
    id_tracker_t *tr = get_id_tracker(ctx, cid);

    double id_iat = (tr->last_ns == 0) ? bus_iat_us : (double)(t_now_ns - tr->last_ns) / 1000.0;
    if (id_iat < 1.0) {
        id_iat = 1.0;
    }
    tr->last_ns = t_now_ns;

    double mean_iat = id_iat;
    if (tr->iat_count > 0) {
        double sum = 0.0;
        for (size_t i = 0; i < tr->iat_count; i++) {
            sum += tr->iat_win[i];
        }
        mean_iat = sum / (double)tr->iat_count;
    }
    double iat_ratio = (mean_iat > 0.0) ? (bus_iat_us / mean_iat) : 1.0;

    tr->iat_win[tr->iat_head] = bus_iat_us;
    tr->iat_head = (tr->iat_head + 1) % ID_IAT_WIN;
    if (tr->iat_count < ID_IAT_WIN) {
        tr->iat_count++;
    }

    uint8_t cur_data[8] = {0};
    uint8_t dlc = (frame->can_dlc <= 8) ? frame->can_dlc : 8;
    for (uint8_t i = 0; i < dlc; i++) {
        cur_data[i] = frame->data[i];
    }

    double byte_delta = 0.0;
    if (tr->has_prev_data) {
        int diff_sum = 0;
        for (int i = 0; i < 8; i++) {
            int d = (int)cur_data[i] - (int)tr->prev_data[i];
            diff_sum += (d < 0) ? -d : d;
        }
        byte_delta = (double)diff_sum / (8.0 * 255.0);
    }
    memcpy(tr->prev_data, cur_data, 8);
    tr->has_prev_data = 1;

    ctx->switch_hist[ctx->switch_head] = cid;
    ctx->switch_head = (ctx->switch_head + 1) % ID_SWITCH_WIN;
    if (ctx->switch_count < ID_SWITCH_WIN) {
        ctx->switch_count++;
    }
    double switch_rate = 0.0;
    if (ctx->switch_count >= 2) {
        size_t transitions = 0;
        size_t start = (ctx->switch_count == ID_SWITCH_WIN) ? ctx->switch_head : 0;
        for (size_t i = 1; i < ctx->switch_count; i++) {
            size_t prev_idx = (start + i - 1) % ID_SWITCH_WIN;
            size_t curr_idx = (start + i) % ID_SWITCH_WIN;
            if (ctx->switch_hist[prev_idx] != ctx->switch_hist[curr_idx]) {
                transitions++;
            }
        }
        switch_rate = (double)transitions / (double)(ctx->switch_count - 1);
    }

    *out_iat_us = bus_iat_us;
    *out_iat_ratio = iat_ratio;
    *out_entropy = compute_payload_entropy(cur_data, dlc);
    *out_byte_delta = byte_delta;
    *out_id_switch_rate = switch_rate;
    (void)bus_density;
}

#define LAT_WINDOW_CAP 32
static double g_lat_window[LAT_WINDOW_CAP];
static size_t g_lat_head = 0;
static size_t g_lat_count = 0;
static double g_avg_lat_us = 0.0;

static double record_rx_latency_us(double lat_us) {
    if (lat_us < 0.1) {
        lat_us = 0.1;
    }
    g_lat_window[g_lat_head] = lat_us;
    g_lat_head = (g_lat_head + 1) % LAT_WINDOW_CAP;
    if (g_lat_count < LAT_WINDOW_CAP) {
        g_lat_count++;
    }
    double sum = 0.0;
    for (size_t i = 0; i < g_lat_count; i++) {
        sum += g_lat_window[i];
    }
    g_avg_lat_us = sum / (double)g_lat_count;
    return g_avg_lat_us;
}

static void reset_latency_window(void) {
    g_lat_head = 0;
    g_lat_count = 0;
    g_avg_lat_us = 0.0;
}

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
        case MODE_ELANTRA: return "elantra";
        case MODE_FSM:     return "fsm";
        case MODE_ML:      return "ml";
        default:           return "unprotected";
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

static void send_telemetry_udp(const struct can_frame *frame, const char *direction,
                               const char *verdict, const char *reason,
                               double lat_us, double ml_score) {
    if (lat_us < 0.1) {
        lat_us = 0.1;
    }
    double avg_lat = (strcmp(direction, "RX") == 0)
                         ? record_rx_latency_us(lat_us)
                         : (g_avg_lat_us > 0.0 ? g_avg_lat_us : lat_us);

    char hex[32];
    size_t pos = 0;
    uint8_t dlc = frame->can_dlc <= 8 ? frame->can_dlc : 8;
    for (uint8_t i = 0; i < dlc && pos + 3 < sizeof(hex); i++) {
        int w = snprintf(&hex[pos], sizeof(hex) - pos,
                         (i == 0) ? "%02X" : " %02X", frame->data[i]);
        if (w > 0) {
            pos += (size_t)w;
        }
    }
    hex[pos] = '\0';

    uint8_t pci = (dlc >= 1) ? (frame->data[0] & PCI_TYPE_MASK) : 0xFFU;
    uint64_t ts_ms = now_ms();

    if (g_capture_csv) {
        fprintf(g_capture_csv,
                "%llu,%s,0x%03X,%s,%s,%.1f,%zu,%.4f,%.4f,%s,%s\n",
                (unsigned long long)ts_ms,
                mode_str(),
                (unsigned int)(frame->can_id & CAN_SFF_MASK),
                pci_str(pci),
                hex,
                g_cur_iat_us,
                g_cur_bus_density,
                g_cur_entropy,
                ml_score,
                verdict,
                reason);
        fflush(g_capture_csv);
    }

    if (g_telem_sock < 0) {
        return;
    }

    char msg[896];
    int n = snprintf(msg, sizeof(msg),
                     "{\"type\":\"frame\",\"ts\":%llu,\"mode\":\"%s\",\"id\":\"0x%03X\","
                     "\"direction\":\"%s\",\"pci\":\"%s\",\"dlc\":%u,\"data\":\"%s\","
                     "\"verdict\":\"%s\",\"reason\":\"%s\",\"ml_score\":%.4f,"
                     "\"ml_phase\":\"%s\",\"learned\":%d,"
                     "\"lat_us\":%.2f,\"avg_latency_us\":%.2f}\n",
                     (unsigned long long)ts_ms,
                     mode_str(),
                     (unsigned int)(frame->can_id & CAN_SFF_MASK),
                     direction,
                     pci_str(pci),
                     (unsigned int)dlc,
                     hex,
                     verdict,
                     reason,
                     ml_score,
                     g_last_ml_phase,
                     g_last_ml_learned,
                     lat_us,
                     avg_lat);
    if (n > 0 && (size_t)n < sizeof(msg)) {
        sendto(g_telem_sock, msg, (size_t)n, 0,
               (struct sockaddr *)&g_telem_addr, sizeof(g_telem_addr));
    }
}

static int send_can_frame(int sock, uint32_t can_id, const uint8_t data[8]) {
    if (g_mode != MODE_ML && g_comm_muted) {
        return 0;
    }
    struct can_frame frame;
    memset(&frame, 0, sizeof(frame));
    frame.can_id = can_id;
    frame.can_dlc = 8;
    memcpy(frame.data, data, 8);

    ssize_t n = write(sock, &frame, sizeof(frame));
    if (n == (ssize_t)sizeof(frame)) {
        send_telemetry_udp(&frame, "TX", "ALLOW", "ECU_TX",
                           g_avg_lat_us > 0.0 ? g_avg_lat_us : 1.0, 0.0);
        return 0;
    }
    return -1;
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

/* Returns: 0 = normal, 1 = A9 silenced ECU, 3 = dropped while silenced */
static int handle_uds_request(int sock, isotp_tx_t *tx, const uint8_t *pdu, uint16_t len) {
    if (len == 0) {
        return 0;
    }

    uint64_t now = now_ms();

    /* Zero-Day A9: 0x10 0x02 (ProgrammingSession) & 0x28 0x03 0x01 (DisableRxAndTx).
     * Valid ISO-TP Single Frame, so BOTH vulnerable and protocol modes let it through! */
    int is_a9 = ((len >= 2 && pdu[0] == 0x10U && pdu[1] == 0x02U) ||
                 (len >= 3 && pdu[0] == 0x28U && pdu[1] == 0x03U && pdu[2] == 0x01U));
    if (is_a9 && g_mode != MODE_ML) {
        tx->state = TX_IDLE;
        g_ecu_silenced_until_ms = now + 3000ULL;
        log_csv("VULN_HIT", "A9", 0, (pdu[0] == 0x10U) ? "SESSION_RESET" : "COMM_DISABLED");
        return 1;
    }

    /* While silenced by A9, drop Read DTCs (0x19 0x02 0x09) and Read VIN (0x22 0xF1 0x90) */
    if (g_mode != MODE_ML && now < g_ecu_silenced_until_ms) {
        if ((len >= 3 && pdu[0] == UDS_SID_READ_DTC && pdu[1] == 0x02U && pdu[2] == 0x09U) ||
            (len >= 3 && pdu[0] == UDS_SID_READ_DID && pdu[1] == 0xF1U && pdu[2] == 0x90U)) {
            return 3;
        }
    }

    /* 1. Read VIN: 0x22 0xF1 0x90 */
    if (len >= 3 && pdu[0] == UDS_SID_READ_DID && pdu[1] == 0xF1U && pdu[2] == 0x90U) {
        uint8_t resp[TEST_VIN_RESP_LEN];
        resp[0] = (uint8_t)(UDS_SID_READ_DID + UDS_POS_RESP_OFFSET);
        resp[1] = 0xF1U;
        resp[2] = 0x90U;
        memcpy(&resp[3], TEST_VIN_STR, TEST_VIN_LEN);
        start_tx_pdu(sock, tx, resp, TEST_VIN_RESP_LEN);
        return 0;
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
        return 0;
    }

    /* 3. Multi-frame Write: 0x2E 0xF1 0x99 + 15 bytes */
    if (len == TEST_WRITE_REQ_LEN && pdu[0] == UDS_SID_WRITE_DID &&
        pdu[1] == 0xF1U && pdu[2] == 0x99U) {
        uint8_t resp[TEST_WRITE_RESP_LEN] = {
            (uint8_t)(UDS_SID_WRITE_DID + UDS_POS_RESP_OFFSET), 0xF1U, 0x99U
        };
        start_tx_pdu(sock, tx, resp, TEST_WRITE_RESP_LEN);
        return 0;
    }

    uint8_t nrc[3] = {UDS_NEG_RESP_SID, pdu[0], 0x11U};
    start_tx_pdu(sock, tx, nrc, 3);
    return 0;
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
            if (g_mode == MODE_FSM) {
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

    int vuln_hit = 0;
    if (rx->state == RX_ACTIVE) {
        if (g_mode == MODE_FSM) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A6", (uint64_t)lat_us, "DROPPED_SF");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A6_RX_LOCKED",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_ELANTRA || g_mode == MODE_UNPROTECTED) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("VULN_HIT", "A6", (uint64_t)lat_us, "OVERWRITTEN");
            rx->state = RX_IDLE;
            vuln_hit = 1;
        } else {
            rx->state = RX_IDLE;
        }
    }

    int uds_rc = handle_uds_request(sock, tx, &frame->data[1], sf_len);
    double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
    if (uds_rc == 1) {
        const char *rsn = (g_mode == MODE_FSM) ? "BYPASSED_FSM_A9" :
                          (g_mode == MODE_ELANTRA) ? "BYPASSED_ELANTRA_STOCK" :
                          "BYPASSED_UNPROTECTED";
        send_telemetry_udp(frame, "RX", "EXPLOITED", rsn, lat_us, g_last_ml_score);
    } else if (vuln_hit) {
        const char *rsn = (g_mode == MODE_ELANTRA) ? "BYPASSED_ELANTRA_STOCK" :
                          "BYPASSED_UNPROTECTED";
        send_telemetry_udp(frame, "RX", "EXPLOITED", rsn, lat_us, g_last_ml_score);
    } else if (uds_rc == 3) {
        send_telemetry_udp(frame, "RX", "BLOCKED", "ECU_SILENCED_A9", lat_us, g_last_ml_score);
    } else {
        send_telemetry_udp(frame, "RX", "ALLOW", "OK", lat_us, g_last_ml_score);
    }
}

static void process_rx_ff(int sock, isotp_rx_t *rx,
                          const struct can_frame *frame, uint64_t t_start_ns) {
    uint16_t ff_len = (uint16_t)(((frame->data[0] & 0x0FU) << 8) | frame->data[1]);
    int vuln_hit = 0;

    if (g_mode == MODE_FSM) {
        if (rx->state == RX_ACTIVE) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A6", (uint64_t)lat_us, "DROPPED_FF");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A6_RX_LOCKED",
                               lat_us, g_last_ml_score);
            return;
        }
        if (ff_len > MAX_VALID_PDU_LEN || ff_len < 8) {
            double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
            log_csv("BLOCKED", "A4", (uint64_t)lat_us, "REJECTED_FF_LEN");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A4_FF_LEN",
                               lat_us, g_last_ml_score);
            return;
        }
    } else if (g_mode == MODE_ELANTRA || g_mode == MODE_UNPROTECTED) {
        if (rx->state == RX_ACTIVE) {
            log_csv("VULN_HIT", "A6", 0, "OVERWRITTEN");
            vuln_hit = 1;
        }
        if (ff_len > MAX_VALID_PDU_LEN) {
            log_csv("VULN_HIT", "A4", 0, "OVERSIZED_ALLOC");
            vuln_hit = 1;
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
    const char *rsn = "OK";
    if (vuln_hit) {
        rsn = (g_mode == MODE_ELANTRA) ? "BYPASSED_ELANTRA_STOCK" : "BYPASSED_UNPROTECTED";
    }
    send_telemetry_udp(frame, "RX",
                       vuln_hit ? "EXPLOITED" : "ALLOW",
                       rsn,
                       (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
}

static void process_rx_cf(int sock, isotp_rx_t *rx, isotp_tx_t *tx,
                          const struct can_frame *frame, uint64_t t_start_ns) {
    if (rx->state != RX_ACTIVE) {
        if (g_mode == MODE_FSM) {
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_IDLE_CF",
                               (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
            return;
        }
        if (g_mode == MODE_ELANTRA || g_mode == MODE_UNPROTECTED) {
            /* Unsolicited CF (e.g. A5 standalone) */
            const char *rsn = (g_mode == MODE_ELANTRA) ? "BYPASSED_ELANTRA_STOCK" : "BYPASSED_UNPROTECTED";
            send_telemetry_udp(frame, "RX", "EXPLOITED", rsn,
                               (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
            return;
        }
        send_telemetry_udp(frame, "RX", "ALLOW", "IDLE_CF",
                           (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
        return;
    }

    uint8_t sn = frame->data[0] & 0x0FU;
    if (sn != rx->expected_sn) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_FSM) {
            log_csv("BLOCKED", "A5", (uint64_t)lat_us, "QUARANTINED_CF");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A5_SN_MISMATCH",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_ELANTRA || g_mode == MODE_UNPROTECTED) {
            log_csv("VULN_HIT", "A5", (uint64_t)lat_us, "RX_ABORTED");
            rx->state = RX_IDLE;
            const char *rsn = (g_mode == MODE_ELANTRA) ? "BYPASSED_ELANTRA_STOCK" : "BYPASSED_UNPROTECTED";
            send_telemetry_udp(frame, "RX", "EXPLOITED", rsn, lat_us, g_last_ml_score);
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
    send_telemetry_udp(frame, "RX", "ALLOW", "OK",
                       (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
}

static void process_rx_fc(isotp_tx_t *tx, const struct can_frame *frame, uint64_t t_start_ns) {
    if (tx->state != TX_WAIT_FC && tx->state != TX_SENDING_CF) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_FSM) {
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_UNSOLICITED_FC",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_ELANTRA) {
            /* Elantra stock ECU ignores unsolicited FC when not waiting for FC */
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_ELANTRA_STACK",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_UNPROTECTED) {
            send_telemetry_udp(frame, "RX", "EXPLOITED", "BYPASSED_UNPROTECTED",
                               lat_us, g_last_ml_score);
            return;
        }
        send_telemetry_udp(frame, "RX", "ALLOW", "IDLE_FC", lat_us, g_last_ml_score);
        return;
    }

    uint8_t fs = frame->data[0] & 0x0FU;
    uint8_t bs = frame->data[1];
    uint8_t stmin_raw = frame->data[2];

    if (fs > FC_OVFLW) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_FSM) {
            log_csv("BLOCKED", "A7", (uint64_t)lat_us, "DROPPED_RESERVED_FC");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A7_RESERVED_FS",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_ELANTRA) {
            log_csv("BLOCKED", "A7", (uint64_t)lat_us, "BLOCKED_BY_ELANTRA_STACK");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_ELANTRA_STACK",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_UNPROTECTED) {
            log_csv("VULN_HIT", "A7", (uint64_t)lat_us, "TX_ABORTED");
            tx->state = TX_IDLE;
            send_telemetry_udp(frame, "RX", "EXPLOITED", "BYPASSED_UNPROTECTED",
                               lat_us, g_last_ml_score);
            return;
        }
    }

    if (fs == FC_OVFLW) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_FSM) {
            log_csv("BLOCKED", "A3", (uint64_t)lat_us, "IGNORED_OVFLW");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A3_OVFLW",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_ELANTRA) {
            log_csv("BLOCKED", "A3", (uint64_t)lat_us, "BLOCKED_BY_ELANTRA_STACK");
            send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_ELANTRA_STACK",
                               lat_us, g_last_ml_score);
            return;
        } else if (g_mode == MODE_UNPROTECTED) {
            log_csv("VULN_HIT", "A3", (uint64_t)lat_us, "TX_ABORTED");
            tx->state = TX_IDLE;
            send_telemetry_udp(frame, "RX", "EXPLOITED", "BYPASSED_UNPROTECTED",
                               lat_us, g_last_ml_score);
            return;
        }
    }

    if (fs == FC_WAIT) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        if (g_mode == MODE_FSM) {
            tx->wft_count++;
            if (tx->wft_count > MAX_WFT_WAIT) {
                log_csv("BLOCKED", "A2", (uint64_t)lat_us, "WFTMAX_EXCEEDED");
                tx->state = TX_IDLE;
                send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A2_WFTMAX",
                                   lat_us, g_last_ml_score);
                return;
            }
            tx->fc_wait_start_ms = now_ms();
        } else if (g_mode == MODE_ELANTRA) {
            tx->wft_count++;
            if (tx->wft_count > MAX_WFT_WAIT) {
                log_csv("BLOCKED", "A2", (uint64_t)lat_us, "BLOCKED_BY_ELANTRA_STACK");
                send_telemetry_udp(frame, "RX", "BLOCKED", "BLOCKED_BY_ELANTRA_STACK",
                                   lat_us, g_last_ml_score);
                return;
            }
            tx->fc_wait_start_ms = now_ms();
        } else if (g_mode == MODE_UNPROTECTED) {
            tx->wft_count++;
            log_csv("VULN_HIT", "A2", (uint64_t)lat_us, "WAIT_EXTENDED");
            tx->fc_wait_start_ms = now_ms();
            send_telemetry_udp(frame, "RX", "EXPLOITED", "BYPASSED_UNPROTECTED",
                               lat_us, g_last_ml_score);
            return;
        }
        send_telemetry_udp(frame, "RX", "ALLOW", "FC_WAIT", lat_us, g_last_ml_score);
        return;
    }

    /* FC_CTS */
    if ((g_mode == MODE_FSM || g_mode == MODE_ELANTRA) && tx->fc_locked) {
        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
        log_csv("BLOCKED", "A1", (uint64_t)lat_us, "DROPPED_SPOOFED_FC");
        send_telemetry_udp(frame, "RX", "BLOCKED",
                           (g_mode == MODE_FSM) ? "BLOCKED_BY_FSM_A1_FC_LOCKED" : "BLOCKED_BY_ELANTRA_STACK",
                           lat_us, g_last_ml_score);
        return;
    }

    int vuln_fc = 0;
    uint32_t stmin = decode_stmin_ms(stmin_raw);
    if (g_mode == MODE_FSM || g_mode == MODE_ELANTRA) {
        if (stmin > STMIN_CLAMP_MAX_MS) {
            stmin = STMIN_CLAMP_MAX_MS;
        }
        tx->fc_locked = 1;
    } else if (g_mode == MODE_UNPROTECTED && bs == 1 && stmin_raw == 127) {
        log_csv("VULN_HIT", "A1", 0, "ACCEPTED_SPOOFED_FC");
        vuln_fc = 1;
    }

    tx->bs = bs;
    tx->bs_counter = 0;
    tx->stmin_ms = stmin;
    tx->wft_count = 0;
    tx->state = TX_SENDING_CF;
    tx->last_tx_ms = 0;
    send_telemetry_udp(frame, "RX",
                       vuln_fc ? "EXPLOITED" : "ALLOW",
                       vuln_fc ? "BYPASSED_UNPROTECTED" : "OK",
                       (double)(now_ns() - t_start_ns) / 1000.0, g_last_ml_score);
}

static void step_tx_and_timeouts(int sock, isotp_rx_t *rx, isotp_tx_t *tx,
                                 const flood_detector_t *fd) {
    uint64_t now = now_ms();
    uint32_t ext = (g_mode == MODE_FSM && fd->congestion_active) ? CONGESTION_EXT_MS : 0;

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

    const char *mstr = buf;
    if (strncmp(buf, "SET_MODE:", 9) == 0) {
        mstr = buf + 9;
    }

    ecu_mode_t new_mode = g_mode;
    if (strcmp(mstr, "unprotected") == 0 || strcmp(mstr, "vulnerable") == 0) {
        new_mode = MODE_UNPROTECTED;
    } else if (strcmp(mstr, "elantra") == 0) {
        new_mode = MODE_ELANTRA;
    } else if (strcmp(mstr, "fsm") == 0 || strcmp(mstr, "protocol") == 0) {
        new_mode = MODE_FSM;
    } else if (strcmp(mstr, "ml") == 0) {
        new_mode = MODE_ML;
    } else {
        return;
    }

    if (new_mode != g_mode) {
        g_mode = new_mode;
        g_comm_muted = 0;
        g_ecu_silenced_until_ms = 0;
        reset_latency_window();
        printf("[ECU] Live mode switched -> %s\n", mode_str());
        fflush(stdout);
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s [--mode <unprotected|elantra|fsm|ml>] [--log <metrics.csv>]\n", prog);
}

int main(int argc, char **argv) {
    const char *log_path = NULL;
    g_mode = MODE_UNPROTECTED;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "unprotected") == 0 || strcmp(argv[i], "vulnerable") == 0) {
                g_mode = MODE_UNPROTECTED;
            } else if (strcmp(argv[i], "elantra") == 0) {
                g_mode = MODE_ELANTRA;
            } else if (strcmp(argv[i], "fsm") == 0 || strcmp(argv[i], "protocol") == 0) {
                g_mode = MODE_FSM;
            } else if (strcmp(argv[i], "ml") == 0) {
                g_mode = MODE_ML;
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

    if (log_path) {
        g_csv_file = fopen(log_path, "w");
        if (!g_csv_file) {
            perror("fopen(--log)");
            return 1;
        }
        fprintf(g_csv_file, "timestamp_ms,mode,event_type,attack_id,proc_overhead_us,status\n");
        fflush(g_csv_file);
    }

    mkdir("logs", 0755);
    g_capture_csv = fopen("logs/vcan_capture.csv", "a");
    if (g_capture_csv) {
        fseek(g_capture_csv, 0, SEEK_END);
        if (ftell(g_capture_csv) == 0) {
            fprintf(g_capture_csv,
                    "timestamp_ms,mode,can_id,pci,raw_hex,iat_us,bus_density_50ms,"
                    "payload_entropy,ml_score,verdict,reason\n");
            fflush(g_capture_csv);
        }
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
    behavior_ctx_t bctx;
    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    memset(&fd, 0, sizeof(fd));
    memset(&bctx, 0, sizeof(bctx));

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
                uint64_t t_frame_ns = now_ns();
                g_last_ml_score = 0.0;
                double bus_iat_us = (last_frame_ns == 0) ? 1000.0 :
                                    (double)(t_frame_ns - last_frame_ns) / 1000.0;
                if (bus_iat_us < 1.0) {
                    bus_iat_us = 1.0;
                }
                last_frame_ns = t_frame_ns;

                size_t win_freq = update_flood_detector(&fd, t_frame_ns / 1000000ULL);
                uint32_t cid = frame.can_id & CAN_SFF_MASK;

                double feat_iat_us = bus_iat_us;
                double feat_iat_ratio = 1.0;
                double feat_entropy = 0.0;
                double feat_byte_delta = 0.0;
                double feat_id_switch = 0.0;
                behavior_ctx_t bctx_saved = bctx;
                compute_behavior_features(&bctx, &frame, t_frame_ns, bus_iat_us, win_freq,
                                          &feat_iat_us, &feat_iat_ratio, &feat_entropy,
                                          &feat_byte_delta, &feat_id_switch);
                g_cur_iat_us = feat_iat_us;
                g_cur_bus_density = win_freq;
                g_cur_entropy = feat_entropy;

                /* CRITICAL: Query /tmp/isotp_ml.sock on EVERY incoming frame so online_ml_ids.py
                 * learns live in the background regardless of active security mode. */
                int ml_drop = 0;
                {
                    int ml_sock = socket(AF_UNIX, SOCK_STREAM, 0);
                    if (ml_sock >= 0) {
                        struct timeval tv;
                        tv.tv_sec = 0;
                        tv.tv_usec = 25000; /* 25ms synchronous timeout */
                        setsockopt(ml_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                        setsockopt(ml_sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

                        struct sockaddr_un un_addr;
                        memset(&un_addr, 0, sizeof(un_addr));
                        un_addr.sun_family = AF_UNIX;
                        snprintf(un_addr.sun_path, sizeof(un_addr.sun_path), "%s", ML_SOCK_PATH);
                        if (connect(ml_sock, (struct sockaddr *)&un_addr, sizeof(un_addr)) == 0) {
                            char qbuf[256];
                            int qlen = snprintf(qbuf, sizeof(qbuf),
                                "{\"iat_us\":%.1f,\"iat_ratio\":%.4f,\"bus_density_50ms\":%zu,"
                                "\"payload_entropy\":%.4f,\"byte_delta_norm\":%.4f,"
                                "\"id_switch_rate\":%.4f}\n",
                                feat_iat_us, feat_iat_ratio, win_freq,
                                feat_entropy, feat_byte_delta, feat_id_switch);
                            if (qlen > 0 && write(ml_sock, qbuf, (size_t)qlen) > 0) {
                                char rbuf[256];
                                ssize_t rn = read(ml_sock, rbuf, sizeof(rbuf) - 1);
                                if (rn > 0) {
                                    rbuf[rn] = '\0';
                                    char *sp = strstr(rbuf, "\"score\"");
                                    if (sp) {
                                        sp = strchr(sp, ':');
                                        if (sp) {
                                            g_last_ml_score = strtod(sp + 1, NULL);
                                        }
                                    }
                                    char *lp = strstr(rbuf, "\"learned\"");
                                    if (lp) {
                                        lp = strchr(lp, ':');
                                        if (lp) {
                                            g_last_ml_learned = (int)strtol(lp + 1, NULL, 10);
                                        }
                                    }
                                    if (strstr(rbuf, "\"ACTIVE\"") != NULL) {
                                        snprintf(g_last_ml_phase, sizeof(g_last_ml_phase), "ACTIVE");
                                    } else if (strstr(rbuf, "\"WARMUP\"") != NULL) {
                                        snprintf(g_last_ml_phase, sizeof(g_last_ml_phase), "WARMUP");
                                    }
                                    if (strstr(rbuf, "\"DROP\"") != NULL) {
                                        ml_drop = 1;
                                    }
                                }
                            }
                        }
                        close(ml_sock);
                    }
                }

                if (ml_drop) {
                    bctx = bctx_saved;
                }

                uint64_t t_start_ns = (g_mode == MODE_ML) ? t_frame_ns : now_ns();

                if (g_mode == MODE_ML && ml_drop) {
                    double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
                    log_csv("BLOCKED", "ML_ANOMALY", (uint64_t)lat_us, "BLOCKED_BY_ML");
                    send_telemetry_udp(&frame, "RX", "BLOCKED", "BLOCKED_BY_ML",
                                       lat_us, g_last_ml_score);
                    step_tx_and_timeouts(sock, &rx, &tx, &fd);
                    continue;
                }

                if (win_freq > FLOOD_MAX_FRAMES && cid != REQ_CAN_ID && cid != RESP_CAN_ID) {
                    double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
                    if (g_mode == MODE_FSM) {
                        send_telemetry_udp(&frame, "RX", "BLOCKED", "BLOCKED_BY_FSM_A8_FLOOD",
                                           lat_us, g_last_ml_score);
                        step_tx_and_timeouts(sock, &rx, &tx, &fd);
                        continue;
                    } else if (g_mode == MODE_ELANTRA) {
                        static unsigned int elantra_flood_div = 0;
                        if ((++elantra_flood_div % 10U) == 1U) {
                            send_telemetry_udp(&frame, "RX", "BLOCKED", "BLOCKED_BY_ELANTRA_STACK",
                                               lat_us, g_last_ml_score);
                        }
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
                } else if (g_mode == MODE_UNPROTECTED && win_freq > FLOOD_MAX_FRAMES && cid != RESP_CAN_ID) {
                    static unsigned int flood_telem_div = 0;
                    if ((++flood_telem_div % 10U) == 1U) {
                        double lat_us = (double)(now_ns() - t_start_ns) / 1000.0;
                        send_telemetry_udp(&frame, "RX", "EXPLOITED",
                                           "BYPASSED_UNPROTECTED", lat_us, g_last_ml_score);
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
    if (g_capture_csv) fclose(g_capture_csv);
    return 0;
}
