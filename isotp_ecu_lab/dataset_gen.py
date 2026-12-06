#!/usr/bin/env python3
"""
Generates isotp_dataset.csv with 12,000 labeled ISO-TP feature vectors
across clean traffic (class 0) and attacks A1-A8 (classes 1-8).
"""

import csv
import os
import random

OUTPUT_CSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "isotp_dataset.csv")

REQ_CAN_ID = 0x7E0
RESP_CAN_ID = 0x7E8
FLOOD_CAN_ID = 0x050

HEADER = [
    "can_id",
    "dlc",
    "pci_type",
    "declared_len",
    "sn_delta",
    "fc_status",
    "iat_us",
    "win_freq_50ms",
    "label",
]


def gen_clean(rng: random.Random) -> list:
    pci = rng.choices([0, 1, 2, 3], weights=[0.25, 0.15, 0.45, 0.15])[0]
    can_id = rng.choice([REQ_CAN_ID, RESP_CAN_ID])
    if pci == 0:  # SF
        dlen = rng.randint(1, 7)
        dlc = rng.randint(dlen + 1, 8)
        sn_delta = 0
        fc_status = 0
        iat_us = rng.randint(5000, 100000)
        win_freq = rng.randint(1, 10)
    elif pci == 1:  # FF
        dlc = 8
        dlen = rng.randint(8, 256)
        sn_delta = 0
        fc_status = 0
        iat_us = rng.randint(5000, 80000)
        win_freq = rng.randint(1, 12)
    elif pci == 2:  # CF
        dlc = 8
        dlen = 0
        sn_delta = 1
        fc_status = 0
        iat_us = rng.randint(4500, 20000)
        win_freq = rng.randint(2, 15)
    else:  # FC
        dlc = rng.choice([3, 8])
        dlen = 0
        sn_delta = 0
        fc_status = rng.choices([0, 1], weights=[0.92, 0.08])[0]
        iat_us = rng.randint(2000, 30000)
        win_freq = rng.randint(1, 10)
    return [can_id, dlc, pci, dlen, sn_delta, fc_status, iat_us, win_freq, 0]


def gen_a1_oversized_ff(rng: random.Random) -> list:
    return [
        REQ_CAN_ID,
        8,
        1,
        rng.randint(257, 4095),
        0,
        0,
        rng.randint(1000, 50000),
        rng.randint(1, 15),
        1,
    ]


def gen_a2_sn_spoof(rng: random.Random) -> list:
    bad_sn = rng.choice([i for i in range(-15, 16) if i != 1])
    return [
        rng.choice([REQ_CAN_ID, RESP_CAN_ID]),
        8,
        2,
        0,
        bad_sn,
        0,
        rng.randint(1000, 15000),
        rng.randint(2, 18),
        2,
    ]


def gen_a3_fc_abuse(rng: random.Random) -> list:
    return [
        REQ_CAN_ID,
        rng.choice([3, 8]),
        3,
        0,
        0,
        rng.choice([1, 2]),
        rng.randint(100, 1800),
        rng.randint(10, 24),
        3,
    ]


def gen_a4_orphan_cf(rng: random.Random) -> list:
    return [
        REQ_CAN_ID,
        8,
        2,
        0,
        rng.choice([0, 2, 3, -1]),
        0,
        rng.randint(100, 1200),
        rng.randint(16, 25),
        4,
    ]


def gen_a5_dlc_mismatch(rng: random.Random) -> list:
    if rng.random() < 0.6:
        # SF with declared_len >= dlc
        dlc = rng.randint(1, 6)
        dlen = rng.randint(dlc, 7)
        pci = 0
    else:
        # FF with truncated DLC < 8
        dlc = rng.randint(2, 7)
        dlen = rng.randint(8, 256)
        pci = 1
    return [
        REQ_CAN_ID,
        dlc,
        pci,
        dlen,
        0,
        0,
        rng.randint(2000, 40000),
        rng.randint(1, 12),
        5,
    ]


def gen_a6_stmin_violation(rng: random.Random) -> list:
    return [
        REQ_CAN_ID,
        8,
        2,
        0,
        1,
        0,
        rng.randint(50, 800),
        rng.randint(15, 25),
        6,
    ]


def gen_a7_id_spoof(rng: random.Random) -> list:
    spoof_id = rng.choice([0x7DF, 0x7E1, 0x7E9, 0x700, 0x755])
    return [
        spoof_id,
        8,
        rng.choice([0, 1]),
        rng.randint(1, 64),
        0,
        0,
        rng.randint(50, 1500),
        rng.randint(1, 15),
        7,
    ]


def gen_a8_bus_flood(rng: random.Random) -> list:
    return [
        FLOOD_CAN_ID,
        8,
        rng.choice([0, 1, 2]),
        rng.randint(0, 8),
        0,
        0,
        rng.randint(20, 400),
        rng.randint(26, 200),
        8,
    ]


def generate_dataset(output_path: str = OUTPUT_CSV, seed: int = 42) -> int:
    rng = random.Random(seed)
    rows = []

    for _ in range(4000):
        rows.append(gen_clean(rng))

    generators = [
        gen_a1_oversized_ff,
        gen_a2_sn_spoof,
        gen_a3_fc_abuse,
        gen_a4_orphan_cf,
        gen_a5_dlc_mismatch,
        gen_a6_stmin_violation,
        gen_a7_id_spoof,
        gen_a8_bus_flood,
    ]
    for gen_fn in generators:
        for _ in range(1000):
            rows.append(gen_fn(rng))

    rng.shuffle(rows)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(HEADER)
        writer.writerows(rows)

    return len(rows)


if __name__ == "__main__":
    count = generate_dataset()
    print(f"Generated {count} rows -> {OUTPUT_CSV}")
