#ifndef FACEACCESS_SIMULATION_GATE_ACTUATOR_H
#define FACEACCESS_SIMULATION_GATE_ACTUATOR_H

#include "gate_monitor.h"

/* Software load only. The adapter may suppress a controller intent, never
 * initiate movement. A single enum represents mutually exclusive directions. */
typedef struct {
    gate_intent requested, applied;
    gate_signal at_open, at_closed, cutoff;
    bool inhibited, release;
} actuator_tick;

typedef struct {
    gate_intent previous;
    bool invalid_request;
} simulated_actuator;

static inline actuator_tick actuator_apply(simulated_actuator *a, gate_output out,
                                          const gate_feedback *feedback, bool reset)
{
    actuator_tick t = {.requested = out.intent, .applied = GATE_HOLD, .release = out.release_requested};
    if (feedback) {
        t.at_open = feedback->at_open;
        t.at_closed = feedback->at_closed;
        t.cutoff = feedback->cutoff_ok;
    }
    bool opening = out.intent == GATE_DRIVE_OPEN && out.state == GATE_OPENING;
    bool closing = out.intent == GATE_DRIVE_CLOSE && out.state == GATE_CLOSING;
    bool endpoints = (t.at_open == GATE_SIGNAL_ON || t.at_open == GATE_SIGNAL_OFF)
        && (t.at_closed == GATE_SIGNAL_ON || t.at_closed == GATE_SIGNAL_OFF)
        && !(t.at_open == GATE_SIGNAL_ON && t.at_closed == GATE_SIGNAL_ON);
    bool safe = feedback && feedback->powered && feedback->beam_proved && endpoints
        && t.cutoff == GATE_SIGNAL_ON && !t.release && !reset
        && (feedback->beam_clear == GATE_SIGNAL_ON || (opening && feedback->beam_clear == GATE_SIGNAL_OFF));

    if (out.intent != GATE_HOLD) {
        bool continuing = a->previous == out.intent;
        bool origin = opening ? t.at_closed == GATE_SIGNAL_ON : t.at_open == GATE_SIGNAL_ON;
        bool start = a->previous == GATE_HOLD && origin && (out.command_result == GATE_STARTED
            || (closing && feedback && feedback->passage && out.command_result == GATE_NO_RESULT));
        bool target = opening ? t.at_open == GATE_SIGNAL_ON : t.at_closed == GATE_SIGNAL_ON;
        if (!safe || (!opening && !closing) || target || (!continuing && !start)) {
            /* Inconsistent controller output requires reinitializing the simulation. */
            a->invalid_request = true;
        }
        if (!a->invalid_request) {
            t.applied = out.intent;
        }
    }
    t.inhibited = t.applied == GATE_HOLD;
    a->previous = t.applied;
    return t;
}
#endif
