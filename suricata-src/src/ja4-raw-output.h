/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SURICATA_JA4_RAW_OUTPUT_H
#define SURICATA_JA4_RAW_OUTPUT_H

#include "flow.h"

typedef bool (*Ja4QuicTxVisitor)(void *tx_ptr, void *user_data);

/**
 * Safely iterate QUIC transactions on a flow using Suricata's AppLayer TX
 * iterator contract (monotonic tx_id advance, overflow guard, and step cap).
 * Returns true as soon as visitor() returns true, or false otherwise.
 */
bool Ja4RawOutputVisitQuicTxs(const Flow *f, Ja4QuicTxVisitor visitor, void *user_data);

/**
 * Extract the un-hashed JA4 input components for a TLS or QUIC flow.
 *
 * On success, the caller owns *ja4_b_raw and *ja4_c_raw and must release
 * both with Ja4RawOutputFreeComponent().  The standard JA4 fingerprint is
 * never modified.
 */
bool Ja4RawOutputGetComponents(const Flow *f, char **ja4_b_raw, char **ja4_c_raw);
void Ja4RawOutputFreeComponent(char *ptr);
void Ja4RawOutputEnable(void);

#endif /* SURICATA_JA4_RAW_OUTPUT_H */
