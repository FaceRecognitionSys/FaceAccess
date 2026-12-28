#include "simulation/gate_actuator.h"
#include "simulation/gate_supervisor.h"

#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error "Actuator regression requires enabled assertions"
#endif

enum { TRAVEL = 4, TRACE_LIMIT = 80 };
typedef struct {
    gate_supervisor safety;
    simulated_actuator adapter;
    actuator_tick trace[TRACE_LIMIT];
    unsigned ticks, starts, results;
    int position;
    bool jammed;
    gate_intent active;
    uint64_t started;
} rig;

static uint64_t now;
static uint64_t clock_ms(void) { return now; }

static gate_feedback sense(const rig *r)
{
    return (gate_feedback){.sampled_ms = now, .beam_clear = GATE_SIGNAL_ON,
        .at_open = r->position == TRAVEL ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
        .at_closed = r->position == 0 ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
        .cutoff_ok = GATE_SIGNAL_ON, .powered = true, .beam_proved = true};
}

static gate_output cycle(rig *r, const gate_feedback *f, gate_command command,
                         bool link, bool reset, bool release)
{
    gate_output out = supervisor_cycle(&r->safety, f, command, link, reset, release);
    actuator_tick tick = actuator_apply(&r->adapter, out, f, reset);
    assert(r->ticks < TRACE_LIMIT);
    r->trace[r->ticks++] = tick;
    assert(tick.requested == out.intent && tick.release == release);
    assert(!r->adapter.invalid_request && tick.applied == out.intent);
    if (out.motion_result != GATE_NO_RESULT) {
        assert(r->active != GATE_HOLD && tick.inhibited && r->starts == r->results + 1);
        if (out.motion_result == GATE_OPENED || out.motion_result == GATE_CLOSED_RESULT) {
            assert(now - r->started < GATE_MOTION_LIMIT_MS);
            assert(tick.cutoff == GATE_SIGNAL_ON);
            if (out.motion_result == GATE_OPENED) {
                assert(r->active == GATE_DRIVE_OPEN && tick.at_open == GATE_SIGNAL_ON);
            } else {
                assert(r->active == GATE_DRIVE_CLOSE && tick.at_closed == GATE_SIGNAL_ON);
            }
        }
        r->active = GATE_HOLD;
        ++r->results;
    }
    if (tick.inhibited) {
        assert(r->active == GATE_HOLD && r->starts == r->results);
    } else {
        assert(!reset && !release && tick.cutoff == GATE_SIGNAL_ON);
        if (r->active == GATE_HOLD) {
            assert(out.command_result == GATE_STARTED || (command == GATE_NO_COMMAND && f && f->passage));
            r->started = now;
            r->active = tick.applied;
            ++r->starts;
        }
        assert(r->active == tick.applied);
        if (!r->jammed) {
            r->position += tick.applied == GATE_DRIVE_OPEN ? 1 : -1;
            assert(r->position >= 0 && r->position <= TRAVEL);
        }
    }
    return out;
}

static gate_output advance(rig *r, gate_command command, bool reset)
{
    now += SAFETY_TICK_MS;
    gate_feedback f = sense(r);
    return cycle(r, &f, command, true, reset, false);
}

static void ready(rig *r, bool open)
{
    *r = (rig){.position = open ? TRAVEL : 0};
    now = 200;
    supervisor_init(&r->safety, clock_ms);
    assert(advance(r, GATE_COMMAND_OPEN, false).state == GATE_INHIBITED);
    assert(advance(r, GATE_COMMAND_CLOSE, true).state == (open ? GATE_OPEN : GATE_CLOSED));
    assert(advance(r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
    assert(!r->starts);
}

static void travel(bool open)
{
    rig r;
    ready(&r, open);
    gate_command cmd = open ? GATE_COMMAND_CLOSE : GATE_COMMAND_OPEN;
    assert(advance(&r, cmd, false).command_result == GATE_STARTED);
    for (int i = 1; i < TRAVEL; ++i) {
        gate_command opposite = open ? GATE_COMMAND_OPEN : GATE_COMMAND_CLOSE;
        assert(advance(&r, opposite, false).command_result == GATE_BUSY);
    }
    assert(advance(&r, GATE_NO_COMMAND, false).motion_result == (open ? GATE_CLOSED_RESULT : GATE_OPENED));
    assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
    assert(r.starts == 1 && r.results == 1);
}

static void timeout_case(unsigned elapsed, bool arrives)
{
    rig r;
    ready(&r, false);
    r.jammed = true;
    assert(advance(&r, GATE_COMMAND_OPEN, false).command_result == GATE_STARTED);
    while (now + SAFETY_TICK_MS < r.started + elapsed) {
        assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_DRIVE_OPEN);
    }
    now = r.started + elapsed;
    if (arrives) r.position = TRAVEL;
    gate_feedback f = sense(&r);
    gate_output out = cycle(&r, &f, GATE_NO_COMMAND, true, false, false);
    assert(out.motion_result == (arrives && elapsed < 1000 ? GATE_OPENED : GATE_FAILED));
    assert(r.results == 1 && advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
}

enum interruption { POWER, CUTOFF, BOUNCE, CONFLICT, OBSTRUCTION, STOP, LINK, RELEASE, RESET };

static void interrupt_close(enum interruption cause)
{
    rig r;
    ready(&r, true);
    assert(advance(&r, GATE_COMMAND_CLOSE, false).intent == GATE_DRIVE_CLOSE);
    assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_DRIVE_CLOSE);
    int stopped = r.position;
    now += SAFETY_TICK_MS;
    gate_feedback f = sense(&r);
    if (cause == POWER) f.powered = false;
    if (cause == CUTOFF) f.cutoff_ok = GATE_SIGNAL_UNKNOWN;
    if (cause == BOUNCE || cause == CONFLICT) f.at_open = GATE_SIGNAL_ON;
    if (cause == CONFLICT) f.at_closed = GATE_SIGNAL_ON;
    if (cause == OBSTRUCTION) f.beam_clear = GATE_SIGNAL_OFF;
    gate_output out = cycle(&r, &f, cause == STOP ? GATE_COMMAND_STOP : GATE_NO_COMMAND,
                            cause != LINK, cause == RESET, cause == RELEASE);
    gate_result expected = cause == OBSTRUCTION ? GATE_OBSTACLE :
        (cause == STOP || cause == LINK || cause == RELEASE) ? GATE_STOPPED_RESULT : GATE_FAILED;
    assert(out.motion_result == expected && r.position == stopped && r.results == 1);
    assert(advance(&r, GATE_COMMAND_CLOSE, false).intent == GATE_HOLD);
    r.position = TRAVEL; /* independent fixture restores one endpoint */
    assert(advance(&r, GATE_NO_COMMAND, true).intent == GATE_HOLD);
    assert(advance(&r, GATE_NO_COMMAND, false).state == GATE_OPEN && r.starts == 1);
    assert(advance(&r, GATE_COMMAND_CLOSE, false).command_result == GATE_STARTED);
    assert(advance(&r, GATE_COMMAND_STOP, false).motion_result == GATE_STOPPED_RESULT);
    assert(r.starts == 2 && r.results == 2);
}

static void adapter_inhibition(void)
{
    rig r;
    ready(&r, false);
    gate_output open = {.state = GATE_OPENING, .intent = GATE_DRIVE_OPEN, .command_result = GATE_STARTED};
    for (int i = 0; i < 5; ++i) {
        gate_feedback f = sense(&r);
        simulated_actuator a = {0};
        gate_output bad = open;
        if (i == 0) bad.intent = (gate_intent)99;
        if (i == 1) f.at_open = GATE_SIGNAL_ON;
        if (i == 2) f.cutoff_ok = GATE_SIGNAL_UNKNOWN;
        if (i == 3) a.previous = GATE_DRIVE_CLOSE;
        if (i == 4) bad.command_result = GATE_NO_RESULT;
        assert(actuator_apply(&a, bad, &f, false).inhibited);
        f = sense(&r);
        assert(a.invalid_request && actuator_apply(&a, open, &f, false).inhibited);
    }
}

int main(void)
{
    travel(false);
    travel(true);
    timeout_case(999, true);
    timeout_case(1000, true);
    timeout_case(1000, false);
    for (int i = POWER; i <= RESET; ++i) interrupt_close((enum interruption)i);
    adapter_inhibition();
    puts("139 passed: simulated load, travel, timing, suppression, feedback and interruptions");
    return 0;
}
