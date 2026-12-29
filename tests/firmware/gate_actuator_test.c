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
#ifndef FACEACCESS_EXTERNAL_CYCLE
static uint64_t clock_ms(void) { return now; }
#endif

static gate_feedback sense(const rig *r)
{
    return (gate_feedback){.sampled_ms = now, .beam_clear = GATE_SIGNAL_ON,
        .at_open = r->position == TRAVEL ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
        .at_closed = r->position == 0 ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
        .cutoff_ok = GATE_SIGNAL_ON, .powered = true, .beam_proved = true};
}

static gate_output trace_output(rig *r, const gate_feedback *f, gate_command command,
                                bool reset, bool release, gate_output out)
{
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

#ifdef FACEACCESS_EXTERNAL_CYCLE
/* Host-only test library. The controller itself runs in QEMU. Feed its
 * replies into the very same load and assertions used by the native tests. */
static rig load;

__declspec(dllexport) void load_init(int position)
{
    assert(position == 0 || position == TRAVEL);
    load = (rig){.position = position};
}

__declspec(dllexport) void load_sense(int *endpoints)
{
    gate_feedback f = sense(&load);
    endpoints[0] = f.at_open == GATE_SIGNAL_ON;
    endpoints[1] = f.at_closed == GATE_SIGNAL_ON;
}

__declspec(dllexport) int load_apply(const int *v, const int *reply)
{
    now = (uint64_t)v[0];
    gate_feedback f = sense(&load);
    f.sampled_ms = (uint64_t)v[1];
    f.beam_clear = v[2] == GATE_CLEAR ? GATE_SIGNAL_ON :
                   v[2] == GATE_BLOCKED ? GATE_SIGNAL_OFF : GATE_SIGNAL_UNKNOWN;
    f.powered = f.beam_proved = v[3] != 0;
    f.at_open = v[4] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF;
    f.at_closed = v[5] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF;
    f.cutoff_ok = v[6] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF;
    f.passage = v[7] != 0;
    gate_output out = {(gate_state)reply[0], (gate_intent)reply[1],
                       (gate_result)reply[2], (gate_result)reply[3], reply[4] != 0};
    trace_output(&load, &f, (gate_command)v[9], v[11] != 0, v[8] != 0, out);
    return load.position;
}
#else
static gate_output cycle(rig *r, const gate_feedback *f, gate_command command,
                         bool link, bool reset, bool release)
{
    return trace_output(r, f, command, reset, release,
                        supervisor_cycle(&r->safety, f, command, link, reset, release));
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

enum hazard { BLOCKED, UNKNOWN, MISSING, STUCK_CLEAR, SENSOR_OFF, BOTH_ENDS, FUTURE, REGRESSION, STALE };

static void hazard_case(enum hazard kind, bool moving, bool offline)
{
    rig r;
    ready(&r, true);
    if (moving) assert(advance(&r, GATE_COMMAND_CLOSE, false).intent == GATE_DRIVE_CLOSE);
    int position = r.position;
    now += SAFETY_TICK_MS;
    gate_feedback f = sense(&r);
    f.passage = true;
    switch (kind) {
        case BLOCKED: f.beam_clear = GATE_SIGNAL_OFF; break;
        case UNKNOWN: f.beam_clear = GATE_SIGNAL_UNKNOWN; break;
        case MISSING: break;
        case STUCK_CLEAR: f.beam_proved = false; break;
        case SENSOR_OFF: f.powered = false; break;
        case BOTH_ENDS: f.at_open = f.at_closed = GATE_SIGNAL_ON; break;
        case FUTURE: ++f.sampled_ms; break;
        case REGRESSION: f.sampled_ms -= SAFETY_TICK_MS + 1; break;
        case STALE: f.sampled_ms -= GATE_SENSOR_MAX_AGE_MS + 1; break;
    }
    /* Also exercise passage-driven closure with no connection to the service. */
    gate_command cmd = moving || offline ? GATE_NO_COMMAND : GATE_COMMAND_CLOSE;
    gate_output out = cycle(&r, kind == MISSING ? NULL : &f, cmd, !offline, false, false);
    assert(r.trace[r.ticks-1].inhibited && r.position == position && r.starts == r.results);
    if (kind == BLOCKED) {
        assert(out.state == (moving ? GATE_STOPPED : GATE_OPEN));
        if (moving) assert(out.motion_result == GATE_OBSTACLE);
        else if (!offline) assert(out.command_result == GATE_OBSTACLE);
        assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
        assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
        return;
    }
    assert(out.state == GATE_FAULT && out.motion_result == (moving ? GATE_FAILED : GATE_NO_RESULT));
    now += SAFETY_TICK_MS;
    out = cycle(&r, NULL, GATE_COMMAND_STOP, false, true, true);
    assert(out.release_requested && out.command_result == GATE_STOPPED_RESULT && out.state == GATE_FAULT);
    assert(advance(&r, GATE_COMMAND_CLOSE, true).state == GATE_FAULT);
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_FAULT);
    assert(advance(&r, GATE_COMMAND_CLOSE, false).state == GATE_FAULT);
    r.position = 2;
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_FAULT); /* no endpoint */
    r.position = TRAVEL;
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_FAULT);
    now += SAFETY_TICK_MS;
    f = sense(&r);
    f.beam_proved = false;
    assert(cycle(&r, &f, GATE_NO_COMMAND, true, false, false).state == GATE_FAULT);
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_FAULT); /* unsettled */
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_FAULT);
    assert(advance(&r, GATE_NO_COMMAND, false).state == GATE_FAULT);
    assert(advance(&r, GATE_NO_COMMAND, true).state == GATE_OPEN);
    assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
    assert(r.starts == (unsigned)moving);
}

static void clear_timing(void)
{
    rig r;
    ready(&r, true);
    gate_feedback f = sense(&r);
    f.beam_clear = GATE_SIGNAL_OFF;
    assert(cycle(&r, &f, GATE_COMMAND_CLOSE, true, false, false).intent == GATE_HOLD);
    now += SAFETY_TICK_MS;
    f = sense(&r);
    assert(cycle(&r, &f, GATE_COMMAND_CLOSE, true, false, false).intent == GATE_HOLD);
    now += 19;
    f = sense(&r);
    assert(cycle(&r, &f, GATE_COMMAND_CLOSE, true, false, false).intent == GATE_HOLD);
    ++now;
    assert(cycle(&r, &f, GATE_COMMAND_CLOSE, true, false, false).intent == GATE_HOLD);
    f = sense(&r);
    assert(cycle(&r, &f, GATE_COMMAND_CLOSE, true, false, false).intent == GATE_DRIVE_CLOSE);
    assert(advance(&r, GATE_COMMAND_STOP, false).motion_result == GATE_STOPPED_RESULT);
}

static void sample_limit(bool gap, bool moving, unsigned elapsed)
{
    rig r;
    ready(&r, true);
    r.jammed = true;
    if (moving) assert(advance(&r, GATE_COMMAND_CLOSE, false).intent == GATE_DRIVE_CLOSE);
    gate_feedback old = sense(&r);
    /* A completed cycle at 50 ms isolates sample age/gap from heartbeat timeout. */
    now += 50;
    assert(cycle(&r, &old, GATE_NO_COMMAND, true, false, false).intent ==
           (moving ? GATE_DRIVE_CLOSE : GATE_HOLD));
    now = old.sampled_ms + elapsed;
    gate_feedback fresh = sense(&r);
    gate_output out = cycle(&r, gap ? &fresh : &old, moving ? GATE_NO_COMMAND : GATE_COMMAND_CLOSE,
                            true, false, false);
    if (elapsed == 100) {
        assert(out.intent == GATE_DRIVE_CLOSE);
        assert(advance(&r, GATE_COMMAND_STOP, false).intent == GATE_HOLD);
    } else {
        assert(out.state == GATE_FAULT && out.intent == GATE_HOLD);
    }
    assert(r.starts == r.results);
}

static void obstacles(void)
{
    clear_timing();
    for (unsigned moving = 0; moving < 2; ++moving) {
        for (int i = BLOCKED; i <= STALE; ++i) {
            hazard_case((enum hazard)i, moving != 0, false);
            hazard_case((enum hazard)i, moving != 0, true);
        }
        for (unsigned elapsed = 100; elapsed <= 101; ++elapsed) {
            sample_limit(false, moving != 0, elapsed);
            sample_limit(true, moving != 0, elapsed);
        }
    }
    puts("140 passed: 36 hazards, distinct clear, 8 age/gap cases, release and deliberate recovery");
}

static gate_output passage(rig *r, bool high, bool clear, bool link, bool reset)
{
    now += SAFETY_TICK_MS;
    gate_feedback f = sense(r);
    f.passage = high;
    if (!clear) f.beam_clear = GATE_SIGNAL_OFF;
    return cycle(r, &f, GATE_NO_COMMAND, link, reset, false);
}

static void passage_edges(bool link)
{
    rig r;
    ready(&r, true);
    assert(passage(&r, false, true, link, false).intent == GATE_HOLD);
    assert(passage(&r, true, true, link, true).intent == GATE_HOLD);
    assert(passage(&r, true, true, link, false).intent == GATE_HOLD);
    assert(passage(&r, false, true, link, false).intent == GATE_HOLD);
    assert(passage(&r, true, false, link, false).intent == GATE_HOLD);
    for (int i = 0; i < 3; ++i)
        assert(passage(&r, true, true, link, false).intent == GATE_HOLD);
    assert(passage(&r, false, true, link, false).intent == GATE_HOLD && r.starts == 0);
    for (int i = 0; i < TRAVEL; ++i)
        assert(passage(&r, true, true, link, false).intent == GATE_DRIVE_CLOSE);
    assert(passage(&r, true, true, link, false).motion_result == GATE_CLOSED_RESULT);
    assert(passage(&r, true, true, link, false).intent == GATE_HOLD);
    assert(r.starts == 1 && r.results == 1);
}

static void passage_competition(int steps, enum interruption cause)
{
    rig r;
    ready(&r, true);
    for (int i = 0; i < steps; ++i)
        assert(passage(&r, true, true, false, false).intent == GATE_DRIVE_CLOSE);
    int position = r.position;
    now += SAFETY_TICK_MS;
    gate_feedback f = sense(&r);
    f.passage = true;
    if (cause == OBSTRUCTION) f.beam_clear = GATE_SIGNAL_OFF;
    if (cause == CUTOFF) f.cutoff_ok = GATE_SIGNAL_OFF;
    gate_output out = cycle(&r, &f, cause == STOP ? GATE_COMMAND_STOP : GATE_NO_COMMAND,
                            false, cause == RESET, cause == RELEASE);
    assert(out.intent == GATE_HOLD && r.position == position && r.results == r.starts);
    gate_result expected = cause == RESET || cause == CUTOFF ? GATE_FAILED :
                           cause == OBSTRUCTION ? GATE_OBSTACLE : GATE_STOPPED_RESULT;
    assert(out.motion_result == (steps ? expected : GATE_NO_RESULT));
    if (cause == CUTOFF || (cause == RESET && steps)) assert(out.state == GATE_FAULT);
    for (int i = 0; i < 3; ++i)
        assert(passage(&r, true, true, true, false).intent == GATE_HOLD);
    assert(r.starts == (unsigned)(steps != 0));
}

static void safe_closing(void)
{
    passage_edges(true);
    passage_edges(false);
    const enum interruption cases[] = {STOP, RELEASE, RESET, OBSTRUCTION, CUTOFF};
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        passage_competition(0, cases[i]);
        passage_competition(2, cases[i]);
        passage_competition(TRAVEL, cases[i]);
    }
    rig r;
    ready(&r, true);
    r.jammed = true;
    assert(passage(&r, true, true, false, false).intent == GATE_DRIVE_CLOSE);
    while (now + SAFETY_TICK_MS < r.started + GATE_MOTION_LIMIT_MS)
        assert(passage(&r, true, true, false, false).intent == GATE_DRIVE_CLOSE);
    r.position = 0;
    assert(passage(&r, true, true, false, false).motion_result == GATE_FAILED);
    assert(now - r.started == 1000 && r.results == 1);
    assert(passage(&r, true, false, false, true).state == GATE_FAULT);
    assert(passage(&r, true, true, false, true).state == GATE_FAULT);
    assert(passage(&r, true, true, false, true).state == GATE_FAULT);
    assert(passage(&r, true, true, false, false).state == GATE_FAULT);
    assert(passage(&r, true, true, false, true).state == GATE_CLOSED);
    assert(r.starts == 1);
    puts("141 passed: passage edges online/offline, 15 precedence cases, endpoint timeout and recovery");
}

static void arrange_state(rig *r, gate_state state)
{
    ready(r, state == GATE_OPEN || state == GATE_CLOSING);
    switch (state) {
        case GATE_INHIBITED: supervisor_init(&r->safety, clock_ms); break;
        case GATE_OPENING: advance(r, GATE_COMMAND_OPEN, false); break;
        case GATE_CLOSING: advance(r, GATE_COMMAND_CLOSE, false); break;
        case GATE_STOPPED: advance(r, GATE_COMMAND_STOP, false); break;
        case GATE_FAULT: cycle(r, NULL, GATE_NO_COMMAND, false, false, false); break;
        default: break;
    }
    assert(r->safety.monitor.platform.controller.state == state);
}

static void override_case(gate_state state, bool link, bool missing, bool held, bool stalled,
                          bool stop, bool release)
{
    rig r;
    arrange_state(&r, state);
    int position = r.position;
    unsigned starts = r.starts;
    now += stalled ? PROGRESS_LIMIT_MS + 1 : SAFETY_TICK_MS;
    gate_feedback f = sense(&r);
    f.passage = true;
    gate_command remote = position == TRAVEL ? GATE_COMMAND_CLOSE : GATE_COMMAND_OPEN;
    gate_command command = stop ? GATE_COMMAND_STOP : remote;
    gate_output out;
    if (stalled) {
        out = trace_output(&r, NULL, command, held, release,
                           supervisor_observe(&r.safety, stop, release));
    } else {
        out = cycle(&r, missing ? NULL : &f, command, link, held, release);
    }
    assert(out.intent == GATE_HOLD && out.release_requested == release);
    if (stop) assert(out.command_result == GATE_STOPPED_RESULT);
    if (missing || stalled || state == GATE_FAULT) assert(out.state == GATE_FAULT);
    assert(r.position == position && r.results == starts);
    for (int i = 0; i < 3; ++i) {
        now += SAFETY_TICK_MS;
        f = sense(&r);
        out = cycle(&r, &f, remote, true, held, release);
        assert(out.intent == GATE_HOLD && out.release_requested == release);
        if (missing || stalled || state == GATE_FAULT) assert(out.state == GATE_FAULT);
    }
    assert(advance(&r, GATE_NO_COMMAND, false).intent == GATE_HOLD);
    assert(r.position == position && r.starts == starts && r.results == starts);
}

static void reboot_case(gate_state state)
{
    rig r;
    arrange_state(&r, state);
    int position = r.position;
    /* Power loss destroys all volatile state. No synthetic completion is inferred. */
    r = (rig){.position = position};
    now = 0;
    supervisor_init(&r.safety, clock_ms);
    assert(r.adapter.previous == GATE_HOLD);
    for (int i = 0; i < 4; ++i) {
        now += SAFETY_TICK_MS;
        gate_feedback f = sense(&r);
        gate_command command = i % 2 ? GATE_COMMAND_OPEN : GATE_COMMAND_CLOSE;
        gate_output out = cycle(&r, &f, command, i > 0, false, i == 0);
        assert(out.state == GATE_INHIBITED && out.intent == GATE_HOLD);
    }
    assert(!r.starts && !r.results && r.position == position);
}

static void emergency(void)
{
    for (int state = GATE_INHIBITED; state <= GATE_FAULT; ++state) {
        reboot_case((gate_state)state);
        for (unsigned mask = 0; mask < 16; ++mask) {
            for (unsigned action = 1; action <= 3; ++action) {
                override_case((gate_state)state, (mask & 1) != 0, (mask & 2) != 0,
                              (mask & 4) != 0, (mask & 8) != 0, (action & 1) != 0, (action & 2) != 0);
            }
        }
    }
    puts("142 passed: seven states, 336 STOP/release combinations and seven inhibited reboots");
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
    obstacles();
    safe_closing();
    emergency();
    return 0;
}
#endif
