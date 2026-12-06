#ifndef ISOTP_COMMON_H
#define ISOTP_COMMON_H

#include <stdint.h>
#include <stddef.h>

/* CAN Interface */
#define CAN_IFACE           "vcan0"

/* Arbitration IDs */
#define REQ_CAN_ID          0x7E0U  /* Tester -> ECU Physical Request */
#define RESP_CAN_ID         0x7E8U  /* ECU -> Tester Physical Response */
#define FLOOD_CAN_ID        0x050U  /* High-priority ID for Attack A8 bus flood */

/* ISO 15765-2 PCI Nibbles */
#define PCI_TYPE_MASK       0xF0U
#define PCI_SF              0x00U   /* Single Frame */
#define PCI_FF              0x10U   /* First Frame */
#define PCI_CF              0x20U   /* Consecutive Frame */
#define PCI_FC              0x30U   /* Flow Control */

/* FlowControl FlowStatus (FS) */
#define FC_CTS              0x00U   /* Continue To Send */
#define FC_WAIT             0x01U   /* Wait */
#define FC_OVFLW            0x02U   /* Overflow */

/* Timing Constants (ms) */
#define N_BS_TIMEOUT_MS     1000
#define N_CR_TIMEOUT_MS     1000
#define STMIN_DEFAULT_MS    5
#define STMIN_CLAMP_MAX_MS  20

/* Hardened Defense Thresholds */
#define MAX_VALID_PDU_LEN   256
#define MAX_WFT_WAIT        3
#define FLOOD_WINDOW_MS     50
#define FLOOD_MAX_FRAMES    25
#define CONGESTION_EXT_MS   500

/* UDP Telemetry & Control Ports */
#define TELEMETRY_UDP_IP    "127.0.0.1"
#define TELEMETRY_UDP_PORT  9999
#define CONTROL_UDP_PORT    9998
#define ML_SOCK_PATH        "/tmp/isotp_ml.sock"
#define ML_ANOMALY_THRESH   0.72

/* Shared ML Feature Vector */
typedef struct {
    uint32_t can_id;
    uint8_t  dlc;
    uint8_t  pci_type;      /* 0=SF, 1=FF, 2=CF, 3=FC */
    uint16_t declared_len;
    int8_t   sn_delta;
    uint8_t  fc_status;
    uint8_t  uds_sid;
    uint32_t iat_us;
    uint16_t win_freq_50ms;
} iso_features_t;

/* UDS Service IDs (SIDs) */
#define UDS_SID_READ_DID        0x22U
#define UDS_SID_READ_DTC        0x19U
#define UDS_SID_WRITE_DID       0x2EU
#define UDS_POS_RESP_OFFSET     0x40U
#define UDS_NEG_RESP_SID        0x7FU

/* UDS Test Payloads */
/* 1. Read VIN: 0x22 0xF1 0x90 -> 0x62 0xF1 0x90 + 17-byte VIN (20 bytes total) */
#define TEST_VIN_STR        "KMHLN4AJ2MU018492"
#define TEST_VIN_LEN        17
#define TEST_VIN_RESP_LEN   20

/* 2. Read DTCs: 0x19 0x02 0x09 -> 0x59 0x02 0xFF + 4 x 3-byte DTCs (15 bytes total) */
/* DTCs: P0300 (0x03,0x00,0x09), P0420 (0x04,0x20,0x09), U0100 (0xC1,0x00,0x09), C0034 (0x40,0x34,0x09) */
#define TEST_DTC_COUNT      4
#define TEST_DTC_RESP_LEN   15

/* 3. Multi-frame Write: 0x2E 0xF1 0x99 + 15 payload bytes (18 bytes total) -> 0x6E 0xF1 0x99 */
#define TEST_WRITE_REQ_LEN  18
#define TEST_WRITE_RESP_LEN 3

#endif /* ISOTP_COMMON_H */
