#include "gate_controller.h"

#include <assert.h>
#include <stdio.h>

static gate_sensors proof(uint64_t now, bool open, bool closed)
{
    return (gate_sensors){.sampled_ms = now, .clearance = GATE_CLEAR, .valid = true,
        .at_open = open, .at_closed = closed, .cutoff_ok = true};
}

static gate_output update(gate_controller *gate, uint64_t now, bool open, bool closed, gate_command command)
{
    return gate_update(gate, now, proof(now, open, closed), command, true, false);
}

static void reset_to(gate_controller *gate, uint64_t now, bool open)
{
    gate_output result = gate_update(gate, now, proof(now, open, !open), GATE_NO_COMMAND, true, true);
    assert(result.state == (open ? GATE_OPEN : GATE_CLOSED) && result.intent == GATE_HOLD);
}

static void startup_and_passage(void)
{
    gate_controller gate;
    gate_init(&gate);
    assert(update(&gate, 0, false, true, GATE_COMMAND_OPEN).state == GATE_INHIBITED);
    assert(update(&gate, 1, false, true, GATE_COMMAND_STOP).state == GATE_INHIBITED);
    gate_output reset = gate_update(&gate, 2, proof(2, false, true), GATE_COMMAND_OPEN, true, true);
    assert(reset.state == GATE_CLOSED && reset.intent == GATE_HOLD && reset.command_result == GATE_DENIED);
    assert(update(&gate, 3, false, true, GATE_COMMAND_OPEN).intent == GATE_DRIVE_OPEN);
    assert(update(&gate, 4, false, false, GATE_COMMAND_CLOSE).command_result == GATE_BUSY);
    assert(update(&gate, 1002, true, false, GATE_NO_COMMAND).motion_result == GATE_OPENED);

    gate_sensors passage = proof(1003, true, false);
    passage.passage = true;
    assert(gate_update(&gate, 1003, passage, GATE_NO_COMMAND, false, false).intent == GATE_DRIVE_CLOSE);
    gate_output final = gate_update(&gate, 1004, proof(1004, false, true), GATE_NO_COMMAND, false, false);
    assert(final.motion_result == GATE_CLOSED_RESULT && final.intent == GATE_HOLD);
}

static void deadlines_and_position(void)
{
    gate_controller gate;
    gate_init(&gate);
    reset_to(&gate, 10, false);
    assert(update(&gate, 11, false, true, GATE_COMMAND_OPEN).command_result == GATE_STARTED);
    gate_output exact = update(&gate, 1011, true, false, GATE_NO_COMMAND);
    assert(exact.state == GATE_FAULT && exact.intent == GATE_HOLD && exact.motion_result == GATE_FAILED);
    assert(update(&gate, 1012, true, false, GATE_COMMAND_CLOSE).state == GATE_FAULT);
    reset_to(&gate, 1013, true);
    assert(update(&gate, 1014, true, false, GATE_COMMAND_CLOSE).intent == GATE_DRIVE_CLOSE);
    assert(update(&gate, 1015, false, false, GATE_NO_COMMAND).intent == GATE_DRIVE_CLOSE);
    assert(update(&gate, 1016, true, false, GATE_NO_COMMAND).state == GATE_FAULT);
    reset_to(&gate, 1017, true);
    assert(update(&gate, 1018, false, false, GATE_NO_COMMAND).state == GATE_FAULT);
}

static void obstacles_and_stop(void)
{
    for (int clearance = GATE_UNKNOWN; clearance <= GATE_BLOCKED; ++clearance) {
        gate_controller gate;
        gate_init(&gate);
        reset_to(&gate, 0, true);
        gate_sensors sensors = proof(1, true, false);
        sensors.clearance = (gate_clearance)clearance;
        gate_output result = gate_update(&gate, 1, sensors, GATE_COMMAND_CLOSE, true, false);
        assert(result.command_result == GATE_OBSTACLE && result.state == GATE_OPEN && result.intent == GATE_HOLD);
        sensors.passage = true;
        assert(gate_update(&gate, 1, sensors, GATE_NO_COMMAND, false, false).intent == GATE_HOLD);
        assert(update(&gate, 2, true, false, GATE_COMMAND_CLOSE).intent == GATE_DRIVE_CLOSE);
        sensors.sampled_ms = 3;
        result = gate_update(&gate, 3, sensors, GATE_NO_COMMAND, true, false);
        assert(result.motion_result == GATE_OBSTACLE && result.state == GATE_STOPPED && result.intent == GATE_HOLD);
        assert(update(&gate, 4, true, false, GATE_COMMAND_CLOSE).intent == GATE_HOLD);
        reset_to(&gate, 5, true);
        assert(update(&gate, 6, true, false, GATE_COMMAND_CLOSE).intent == GATE_DRIVE_CLOSE);
        result = update(&gate, 7, false, true, GATE_COMMAND_STOP);
        assert(result.motion_result == GATE_STOPPED_RESULT && result.command_result == GATE_STOPPED_RESULT);
        assert(result.intent == GATE_HOLD);
    }
}

static void faults_and_egress(void)
{
    gate_controller gate;
    gate_init(&gate);
    gate_sensors sensors = proof(0, true, false);
    assert(gate_update(&gate, 100, sensors, GATE_NO_COMMAND, true, true).state == GATE_OPEN);
    assert(gate_update(&gate, 101, sensors, GATE_COMMAND_CLOSE, true, false).state == GATE_FAULT);
    reset_to(&gate, 102, true);
    assert(update(&gate, 101, true, false, GATE_COMMAND_CLOSE).state == GATE_FAULT);
    assert(update(&gate, 103, true, true, GATE_COMMAND_STOP).state == GATE_FAULT);
    sensors = proof(104, true, false);
    sensors.cutoff_ok = false;
    sensors.local_egress = true;
    gate_output result = gate_update(&gate, 104, sensors, GATE_COMMAND_CLOSE, false, true);
    assert(result.state == GATE_FAULT && result.release_requested && result.intent == GATE_HOLD);
    reset_to(&gate, 105, false);
    assert(gate_update(&gate, 106, proof(106, false, true), GATE_COMMAND_OPEN, false, false).intent == GATE_HOLD);
    assert(update(&gate, 107, false, true, GATE_COMMAND_OPEN).intent == GATE_DRIVE_OPEN);
    result = gate_update(&gate, 108, proof(108, false, false), GATE_NO_COMMAND, false, false);
    assert(result.state == GATE_STOPPED && result.motion_result == GATE_STOPPED_RESULT);
    sensors = proof(109, false, false);
    sensors.local_egress = true;
    result = gate_update(&gate, 109, sensors, GATE_NO_COMMAND, false, false);
    assert(result.intent == GATE_HOLD && result.release_requested);
    assert(gate_update(&gate, 110, proof(111, false, true), GATE_COMMAND_OPEN, true, true).state == GATE_FAULT);
    sensors = proof(111, false, true);
    sensors.clearance = (gate_clearance)99;
    assert(gate_update(&gate, 111, sensors, GATE_COMMAND_OPEN, true, true).intent == GATE_HOLD);
    gate_init(&gate);
    assert(update(&gate, 0, false, true, GATE_COMMAND_OPEN).state == GATE_INHIBITED);
}

int main(void)
{
    startup_and_passage();
    deadlines_and_position();
    obstacles_and_stop();
    faults_and_egress();
    puts("84 passed: startup and passage, exact deadlines, position faults, obstacles, STOP, cutoff and offline egress");
    return 0;
}
