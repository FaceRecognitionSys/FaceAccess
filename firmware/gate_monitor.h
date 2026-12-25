#ifndef FACEACCESS_GATE_MONITOR_H
#define FACEACCESS_GATE_MONITOR_H

#include "gate_platform.h"

/* Software fixture interval. Physical qualification requires bench measurements. */
#define GATE_CLEAR_SETTLE_MS UINT64_C(20)

typedef enum { GATE_SIGNAL_UNKNOWN, GATE_SIGNAL_OFF, GATE_SIGNAL_ON } gate_signal;

typedef struct {
    uint64_t sampled_ms;
    gate_signal beam_clear, at_open, at_closed, cutoff_ok;
    bool powered, beam_proved, passage;
} gate_feedback;

typedef struct {
    gate_platform platform;
    uint64_t last_sample_ms, clear_since_ms;
    bool seen, qualifying_clear, reset_held;
} gate_monitor;

void gate_monitor_init(gate_monitor *monitor, gate_clock_ms clock_ms);
/* A missing sample is supplied as NULL. Local release has an independent input. */
void gate_monitor_sample(gate_monitor *monitor, const gate_feedback *feedback,
                         gate_command command, bool connected, bool reset, bool local_egress);

#endif
