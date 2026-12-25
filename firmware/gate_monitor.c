#include "gate_monitor.h"

static bool known(gate_signal signal)
{
    return signal == GATE_SIGNAL_OFF || signal == GATE_SIGNAL_ON;
}

void gate_monitor_init(gate_monitor *monitor, gate_clock_ms clock_ms)
{
    *monitor = (gate_monitor){0};
    gate_platform_init(&monitor->platform, clock_ms);
}

void gate_monitor_sample(gate_monitor *monitor, const gate_feedback *feedback,
                         gate_command command, bool connected, bool reset, bool local_egress)
{
    uint64_t now = monitor->platform.clock_ms();
    gate_sensors sample = {.local_egress = local_egress};
    bool pressed = reset && !monitor->reset_held;
    monitor->reset_held = reset;

    if (feedback && feedback->sampled_ms <= now && now - feedback->sampled_ms <= GATE_SENSOR_MAX_AGE_MS
            && (!monitor->seen || feedback->sampled_ms >= monitor->last_sample_ms)) {
        const bool new_reading = !monitor->seen || feedback->sampled_ms > monitor->last_sample_ms;
        const bool gap = monitor->seen && feedback->sampled_ms - monitor->last_sample_ms > GATE_SENSOR_MAX_AGE_MS;
        sample.sampled_ms = feedback->sampled_ms;
        sample.at_open = feedback->at_open == GATE_SIGNAL_ON;
        sample.at_closed = feedback->at_closed == GATE_SIGNAL_ON;
        sample.cutoff_ok = feedback->cutoff_ok == GATE_SIGNAL_ON;
        sample.passage = feedback->passage;
        sample.valid = !gap && feedback->powered && feedback->beam_proved && known(feedback->beam_clear)
            && known(feedback->at_open) && known(feedback->at_closed) && sample.cutoff_ok
            && !(sample.at_open && sample.at_closed);

        if (sample.valid && feedback->beam_clear == GATE_SIGNAL_ON) {
            if (new_reading && !monitor->qualifying_clear) {
                monitor->clear_since_ms = sample.sampled_ms;
                monitor->qualifying_clear = true;
            }
            /* Clear recovery is filtered. Closure stays inhibited while the beam settles. */
            sample.clearance = GATE_BLOCKED;
            if (monitor->qualifying_clear && sample.sampled_ms - monitor->clear_since_ms >= GATE_CLEAR_SETTLE_MS) {
                sample.clearance = GATE_CLEAR;
            }
        } else {
            monitor->qualifying_clear = false;
            sample.clearance = sample.valid ? GATE_BLOCKED : GATE_UNKNOWN;
        }
        monitor->seen = true;
        monitor->last_sample_ms = sample.sampled_ms;
    } else {
        monitor->qualifying_clear = false;
    }

    bool deliberate_reset = pressed && sample.clearance == GATE_CLEAR;
    if (reset && command != GATE_COMMAND_STOP) {
        command = GATE_NO_COMMAND;
    }
    monitor->platform.snapshot = gate_update(&monitor->platform.controller, now, sample,
                                             command, connected, deliberate_reset);
}
