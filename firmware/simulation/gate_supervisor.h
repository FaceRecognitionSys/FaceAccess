#ifndef FACEACCESS_SIMULATION_GATE_SUPERVISOR_H
#define FACEACCESS_SIMULATION_GATE_SUPERVISOR_H

#include "gate_monitor.h"
#include <stddef.h>

/* Serialized simulation. Observer calls are scheduled independently from
 * completed safety cycles. No hardware watchdog or concurrent ISR access. */
#define SAFETY_TICK_MS UINT64_C(20)
#define PROGRESS_LIMIT_MS UINT64_C(100)

typedef struct {
    gate_monitor monitor;
    uint64_t last_check, completed;
} gate_supervisor;

static inline void supervisor_init(gate_supervisor *s, gate_clock_ms clock_ms)
{
    gate_monitor_init(&s->monitor, clock_ms);
    s->last_check = s->completed = clock_ms();
}

static inline gate_output supervisor_observe(gate_supervisor *s, bool stop, bool release)
{
    gate_monitor *m = &s->monitor;
    uint64_t now = m->platform.clock_ms();
    bool missed = now < s->last_check || now - s->completed > PROGRESS_LIMIT_MS;
    if (now >= s->last_check) {
        s->last_check = now;
    }
    if (missed || stop || release) {
        /* No assumed feedback while the cycle is stalled. Preserve the
         * independent release indication and STOP even in a latched fault. */
        gate_monitor_sample(m, NULL, stop ? GATE_COMMAND_STOP : GATE_NO_COMMAND,
                            false, m->reset_held, release);
    }
    return m->platform.snapshot;
}

static inline gate_output supervisor_cycle(gate_supervisor *s, const gate_feedback *feedback,
                                          gate_command command, bool connected, bool reset, bool release)
{
    uint64_t now = s->monitor.platform.clock_ms();
    bool late = now < s->last_check || now - s->completed > PROGRESS_LIMIT_MS;
    if (now >= s->last_check) {
        s->last_check = now;
    }
    gate_monitor_sample(&s->monitor, late ? NULL : feedback, command, connected, reset, release);
    /* A returning task cannot erase a missed deadline with a fresh sample. */
    uint64_t done = s->monitor.platform.clock_ms();
    if (done < s->last_check || (!late && done - s->completed > PROGRESS_LIMIT_MS)) {
        return supervisor_observe(s, command == GATE_COMMAND_STOP, release);
    }
    s->last_check = s->completed = done;
    return s->monitor.platform.snapshot;
}
#endif
