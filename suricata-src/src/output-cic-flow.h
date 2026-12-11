/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 */

#ifndef SURICATA_OUTPUT_CIC_FLOW_H
#define SURICATA_OUTPUT_CIC_FLOW_H

#include "decode.h"
#include "flow.h"
#include "threadvars.h"

void CicFlowLogRegister(void);
bool CicFlowOutputEnabled(void);
void CicFlowUpdatePacket(ThreadVars *tv, Flow *f, const Packet *p);

#endif /* SURICATA_OUTPUT_CIC_FLOW_H */
