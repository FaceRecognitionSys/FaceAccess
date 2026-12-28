#include "simulation/gate_supervisor.h"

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

static gate_output cycle(gate_supervisor *s, bool open, gate_command cmd, bool reset)
{
    gate_feedback f = proof(open);
    return supervisor_cycle(s, &f, cmd, true, reset, false);
}

static void drive(gate_supervisor *s, bool closing)
{
    now = 0;
    supervisor_init(s, clock_ms);
    assert(s->monitor.platform.snapshot.intent == GATE_HOLD);
    assert(cycle(s, closing, GATE_COMMAND_OPEN, false).state == GATE_INHIBITED);
    now += SAFETY_TICK_MS;
    assert(cycle(s, closing, GATE_NO_COMMAND, true).state == (closing ? GATE_OPEN : GATE_CLOSED));
    now += SAFETY_TICK_MS;
    assert(cycle(s, closing, closing ? GATE_COMMAND_CLOSE : GATE_COMMAND_OPEN, false).intent ==
           (closing ? GATE_DRIVE_CLOSE : GATE_DRIVE_OPEN));
}

static void supervision(void)
{
    gate_supervisor s;
    for (unsigned direction = 0; direction < 2; ++direction) {
        bool closing = direction != 0;
        drive(&s, closing);
        gate_output previous = s.monitor.platform.snapshot;
        now += 99;
        assert(supervisor_observe(&s, false, false).intent == previous.intent);
        ++now;
        assert(supervisor_observe(&s, false, false).intent == previous.intent);
        ++now;
        gate_output stopped = supervisor_observe(&s, false, false);
        assert(stopped.state == GATE_FAULT && stopped.intent == GATE_HOLD && stopped.motion_result == GATE_FAILED);
        assert(cycle(&s, closing, GATE_COMMAND_OPEN, true).state == GATE_FAULT);
        for (int i = 0; i < 3; ++i) {
            now += SAFETY_TICK_MS;
            assert(cycle(&s, closing, GATE_COMMAND_OPEN, true).state == GATE_FAULT);
        }
        assert(cycle(&s, closing, GATE_NO_COMMAND, false).state == GATE_FAULT);
        now += SAFETY_TICK_MS;
        assert(cycle(&s, closing, GATE_NO_COMMAND, true).state == (closing ? GATE_OPEN : GATE_CLOSED));

        drive(&s, closing);
        now += SAFETY_TICK_MS;
        assert(cycle(&s, closing, GATE_NO_COMMAND, true).state == GATE_FAULT);
        now += SAFETY_TICK_MS;
        assert(cycle(&s, closing, GATE_NO_COMMAND, true).intent == GATE_HOLD);
        drive(&s, closing);
        now += PROGRESS_LIMIT_MS + 1;
        assert(cycle(&s, !closing, GATE_COMMAND_OPEN, false).state == GATE_FAULT);
        drive(&s, closing);
        supervisor_init(&s, clock_ms);
        assert(s.monitor.platform.snapshot.intent == GATE_HOLD);
        assert(supervisor_cycle(&s, NULL, GATE_COMMAND_OPEN, true, false, false).state == GATE_FAULT);
        drive(&s, closing);
        now -= 1;
        assert(supervisor_observe(&s, false, false).state == GATE_FAULT);
        drive(&s, closing);
        gate_feedback f = proof(closing);
        assert(supervisor_cycle(&s, &f, GATE_NO_COMMAND, false, false, false).intent == GATE_HOLD);
        assert(cycle(&s, closing, GATE_NO_COMMAND, false).intent == GATE_HOLD);
        drive(&s, closing);
        now += 101;
        stopped = supervisor_observe(&s, true, true);
        assert(stopped.release_requested && stopped.command_result == GATE_STOPPED_RESULT && stopped.intent == GATE_HOLD);

        for (unsigned test = 0; test < 3; ++test) {
            drive(&s, closing);
            for (unsigned n = 1; n < 50; ++n) {
                now += SAFETY_TICK_MS;
                assert(cycle(&s, closing, GATE_NO_COMMAND, false).intent == previous.intent);
            }
            now += test == 0 ? 19 : 20;
            gate_output end = cycle(&s, !closing, test == 2 ? GATE_COMMAND_STOP : GATE_NO_COMMAND, false);
            assert(end.intent == GATE_HOLD);
            if (test == 0) {
                assert(end.motion_result == (closing ? GATE_CLOSED_RESULT : GATE_OPENED));
            } else {
                assert(end.motion_result == (test == 1 ? GATE_FAILED : GATE_STOPPED_RESULT));
            }
        }
    }
    puts("136 passed: safety cycles, stall, reset, STOP, disconnect and timing");
}

/* Digest individual result fields, never padding or native byte order. */
static uint32_t endurance(void)
{
    gate_supervisor s;
    uint32_t digest = 2166136261u;
    now = 0;
    supervisor_init(&s, clock_ms);
    assert(cycle(&s, false, GATE_NO_COMMAND, false).state == GATE_INHIBITED);
    now += SAFETY_TICK_MS;
    assert(cycle(&s, false, GATE_NO_COMMAND, true).state == GATE_CLOSED);
    for (unsigned n = 0; n < 1000; ++n) {
        static const gate_state states[] = {GATE_OPENING, GATE_OPENING, GATE_OPEN,
                                            GATE_CLOSING, GATE_CLOSING, GATE_CLOSED};
        for (unsigned phase = 0; phase < 6; ++phase) {
            now += SAFETY_TICK_MS;
            gate_feedback f = proof(phase == 2 || phase == 3);
            if (phase == 1 || phase == 4) {
                f.at_open = f.at_closed = GATE_SIGNAL_OFF;
            }
            f.passage = phase == 3;
            gate_output out = supervisor_cycle(&s, &f, phase == 0 ? GATE_COMMAND_OPEN : GATE_NO_COMMAND,
                                               phase < 3 || n % 2 == 0, false, false);
            if (out.state != states[phase]) {
                printf("157 cycle %u phase %u failed\n", n + 1, phase);
            }
            assert(out.state == states[phase] && !out.release_requested);
            assert(out.intent == (phase < 2 ? GATE_DRIVE_OPEN : phase == 2 || phase == 5 ? GATE_HOLD : GATE_DRIVE_CLOSE));
            assert(out.command_result == (phase == 0 ? GATE_STARTED : GATE_NO_RESULT));
            assert(out.motion_result == (phase == 2 ? GATE_OPENED : phase == 5 ? GATE_CLOSED_RESULT : GATE_NO_RESULT));
            unsigned fields = (unsigned)out.state | ((unsigned)out.intent << 4)
                | ((unsigned)out.command_result << 8) | ((unsigned)out.motion_result << 12);
            digest = (digest ^ fields) * 16777619u;
        }
    }
    assert(now == 120020 && s.completed == now);
    return digest;
}

static void interrupted(bool closing, unsigned fault, unsigned phase)
{
    gate_supervisor s;
    drive(&s, closing);
    gate_command cmd = closing ? GATE_COMMAND_CLOSE : GATE_COMMAND_OPEN;
    for (unsigned i = 0; i < phase * 4; ++i) {
        now += SAFETY_TICK_MS;
        gate_feedback moving = proof(closing);
        moving.at_open = moving.at_closed = GATE_SIGNAL_OFF;
        assert(supervisor_cycle(&s, &moving, GATE_NO_COMMAND, true, false, false).intent != GATE_HOLD);
    }
    now += SAFETY_TICK_MS;
    gate_feedback sample = proof(closing);
    sample.at_open = sample.at_closed = GATE_SIGNAL_OFF;
    gate_output out;
    switch (fault) {
    case 0: out = supervisor_cycle(&s, &sample, GATE_NO_COMMAND, false, false, false); break;
    case 1: supervisor_init(&s, clock_ms); out = s.monitor.platform.snapshot; break;
    case 2:
        sample.sampled_ms = 0;
        if (now < 101) {
            now = 101;
        }
        out = supervisor_cycle(&s, &sample, GATE_NO_COMMAND, true, false, false);
        break;
    case 3:
        sample.beam_clear = GATE_SIGNAL_OFF;
        out = supervisor_cycle(&s, &sample, GATE_NO_COMMAND, true, false, false);
        if (!closing) {
            assert(out.intent == GATE_DRIVE_OPEN && out.motion_result == GATE_NO_RESULT);
            out = supervisor_cycle(&s, &sample, GATE_COMMAND_STOP, true, false, false);
        } else {
            assert(out.motion_result == GATE_OBSTACLE);
        }
        break;
    case 4:
        sample.cutoff_ok = GATE_SIGNAL_OFF;
        out = supervisor_cycle(&s, &sample, GATE_NO_COMMAND, true, false, false);
        break;
    default:
        now += PROGRESS_LIMIT_MS;
        out = supervisor_observe(&s, false, false);
    }
    assert(out.intent == GATE_HOLD && out.motion_result != GATE_OPENED && out.motion_result != GATE_CLOSED_RESULT);
    if (fault == 2 || fault >= 4) assert(out.state == GATE_FAULT);
    if (fault == 0) assert(out.state == GATE_STOPPED);
    if (fault == 1) assert(out.state == GATE_INHIBITED);
    now += SAFETY_TICK_MS;
    sample = proof(closing);
    out = supervisor_cycle(&s, &sample, GATE_COMMAND_STOP, false, false, true);
    assert(out.release_requested && out.intent == GATE_HOLD && out.command_result == GATE_STOPPED_RESULT);
    now += SAFETY_TICK_MS;
    /* A stall discards the late sample. Re-establish continuity and clear proof. */
    for (unsigned i = 0; i < 4; ++i) {
        assert(cycle(&s, closing, cmd, false).intent == GATE_HOLD);
        now += SAFETY_TICK_MS;
    }
    assert(cycle(&s, closing, cmd, true).state == (closing ? GATE_OPEN : GATE_CLOSED));
    now += SAFETY_TICK_MS;
    assert(cycle(&s, closing, GATE_NO_COMMAND, false).intent == GATE_HOLD);
    now += SAFETY_TICK_MS;
    assert(cycle(&s, closing, cmd, false).command_result == GATE_STARTED);
    now += SAFETY_TICK_MS;
    assert(cycle(&s, !closing, GATE_NO_COMMAND, false).motion_result == (closing ? GATE_CLOSED_RESULT : GATE_OPENED));
}

static void reliability(void)
{
    uint32_t first = endurance();
    uint32_t second = endurance();
    assert(first == second);
    for (unsigned fault = 0; fault < 6; ++fault)
        for (unsigned stage = 0; stage < 3; ++stage)
            for (unsigned direction = 0; direction < 2; ++direction)
                interrupted(direction != 0, fault, stage);
    printf("157 passed: 2x1000 cycles digest %08lx %08lx, 36 faults, supervisor %u bytes, queue 0\n",
           (unsigned long)first, (unsigned long)second, (unsigned)sizeof(gate_supervisor));
}

void gate_monitor_verify(void)
{
    reliability();
    supervision();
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
