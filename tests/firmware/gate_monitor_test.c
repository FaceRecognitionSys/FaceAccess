#include "gate_monitor.h"

#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error "Sensor regression requires enabled assertions"
#endif

static uint64_t now;

static uint64_t clock_ms(void)
{
    return now;
}

static gate_feedback proof(bool open)
{
    return (gate_feedback){.sampled_ms = now, .beam_clear = GATE_SIGNAL_ON,
        .at_open = open ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
        .at_closed = open ? GATE_SIGNAL_OFF : GATE_SIGNAL_ON, .cutoff_ok = GATE_SIGNAL_ON,
        .powered = true, .beam_proved = true};
}

static gate_output tick(gate_monitor *monitor, gate_feedback *feedback, gate_command command, bool reset)
{
    gate_monitor_sample(monitor, feedback, command, true, reset, false);
    return monitor->platform.snapshot;
}

static void ready(gate_monitor *monitor, bool open)
{
    now = 10;
    gate_monitor_init(monitor, clock_ms);
    gate_feedback feedback = proof(open);
    assert(tick(monitor, &feedback, GATE_COMMAND_OPEN, false).state == GATE_INHIBITED);
    now = 30;
    feedback = proof(open);
    gate_output result = tick(monitor, &feedback, GATE_COMMAND_OPEN, true);
    assert(result.state == (open ? GATE_OPEN : GATE_CLOSED) && result.intent == GATE_HOLD);
}

static void closure_and_bounce(void)
{
    gate_monitor monitor;
    ready(&monitor, true);
    gate_feedback feedback = proof(true);
    feedback.beam_clear = GATE_SIGNAL_OFF;
    assert(tick(&monitor, &feedback, GATE_COMMAND_CLOSE, false).command_result == GATE_OBSTACLE);
    now = 31;
    feedback = proof(true);
    assert(tick(&monitor, &feedback, GATE_COMMAND_CLOSE, false).intent == GATE_HOLD);
    now = 49;
    feedback = proof(true);
    feedback.beam_clear = GATE_SIGNAL_OFF;
    assert(tick(&monitor, &feedback, GATE_COMMAND_CLOSE, false).intent == GATE_HOLD);
    now = 50;
    feedback = proof(true);
    assert(tick(&monitor, &feedback, GATE_COMMAND_CLOSE, false).intent == GATE_HOLD);
    now = 69;
    feedback = proof(true);
    assert(tick(&monitor, &feedback, GATE_COMMAND_CLOSE, false).intent == GATE_HOLD);
    now = 70;
    feedback = proof(true);
    feedback.passage = true;
    gate_monitor_sample(&monitor, &feedback, GATE_NO_COMMAND, false, false, false);
    assert(monitor.platform.snapshot.intent == GATE_DRIVE_CLOSE);
    now = 71;
    feedback = proof(true);
    feedback.beam_clear = GATE_SIGNAL_OFF;
    gate_output stopped = tick(&monitor, &feedback, GATE_NO_COMMAND, false);
    assert(stopped.intent == GATE_HOLD && stopped.motion_result == GATE_OBSTACLE);
    assert(tick(&monitor, &feedback, GATE_COMMAND_STOP, true).command_result == GATE_STOPPED_RESULT);
}

static void input_faults(void)
{
    for (unsigned fault = 0; fault < 9; ++fault) {
        gate_monitor monitor;
        ready(&monitor, false);
        gate_feedback feedback = proof(false);
        switch (fault) {
        case 0: feedback.at_open = GATE_SIGNAL_UNKNOWN; break;
        case 1: feedback.at_open = GATE_SIGNAL_ON; break;
        case 2: feedback.cutoff_ok = GATE_SIGNAL_OFF; break;
        case 3: feedback.powered = false; break;
        case 4: feedback.beam_proved = false; break;
        case 5: feedback.beam_clear = GATE_SIGNAL_UNKNOWN; break;
        case 6: --feedback.sampled_ms; break;
        case 7: ++feedback.sampled_ms; break;
        case 8: now += GATE_SENSOR_MAX_AGE_MS + 1; break;
        }
        gate_monitor_sample(&monitor, &feedback, GATE_COMMAND_STOP, false, false, true);
        gate_output result = monitor.platform.snapshot;
        assert(result.state == GATE_FAULT && result.intent == GATE_HOLD);
        assert(result.command_result == GATE_STOPPED_RESULT && result.release_requested);
    }
}

static void reset_and_outage(void)
{
    gate_monitor monitor;
    ready(&monitor, false);
    now = 31;
    gate_feedback feedback = proof(false);
    assert(tick(&monitor, &feedback, GATE_COMMAND_OPEN, false).intent == GATE_DRIVE_OPEN);
    gate_monitor_sample(&monitor, NULL, GATE_NO_COMMAND, false, true, true);
    assert(monitor.platform.snapshot.state == GATE_FAULT && monitor.platform.snapshot.release_requested);
    now = 32;
    feedback = proof(false);
    assert(tick(&monitor, &feedback, GATE_NO_COMMAND, true).state == GATE_FAULT);
    now = 52;
    feedback = proof(false);
    assert(tick(&monitor, &feedback, GATE_COMMAND_OPEN, true).state == GATE_FAULT);
    assert(tick(&monitor, &feedback, GATE_COMMAND_OPEN, false).state == GATE_FAULT);
    assert(tick(&monitor, &feedback, GATE_COMMAND_OPEN, true).state == GATE_CLOSED);
    now += GATE_SENSOR_MAX_AGE_MS;
    assert(tick(&monitor, &feedback, GATE_NO_COMMAND, false).state == GATE_CLOSED);
    ++now;
    assert(tick(&monitor, &feedback, GATE_NO_COMMAND, false).state == GATE_FAULT);
}

void gate_monitor_verify(void)
{
    closure_and_bounce();
    input_faults();
    reset_and_outage();
}

#ifndef FACEACCESS_SENSOR_REGRESSION
int main(void)
{
    gate_monitor_verify();
    puts("88 passed: sensor validity, chatter, timing, inhibit, STOP, offline release and reset");
    return 0;
}
#endif
