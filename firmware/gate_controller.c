#include "gate_controller.h"

static bool moving(gate_state state)
{
    return state == GATE_OPENING || state == GATE_CLOSING;
}

static gate_output output(const gate_controller *controller, gate_result motion, gate_result command, bool egress)
{
    gate_intent intent = GATE_HOLD;
    if (controller->state == GATE_OPENING) {
        intent = GATE_DRIVE_OPEN;
    } else if (controller->state == GATE_CLOSING) {
        intent = GATE_DRIVE_CLOSE;
    }
    return (gate_output){controller->state, intent, motion, command, egress};
}

static gate_output stop(gate_controller *controller, gate_state next, gate_result motion,
                        gate_result command, bool egress)
{
    gate_result interrupted = moving(controller->state) ? motion : GATE_NO_RESULT;
    if (controller->state != GATE_FAULT) {
        controller->state = next;
    }
    return output(controller, interrupted, command, egress);
}

void gate_init(gate_controller *controller)
{
    *controller = (gate_controller){.state = GATE_INHIBITED};
}

gate_output gate_update(gate_controller *controller, uint64_t now_ms, gate_sensors sensors,
                        gate_command command, bool connected, bool local_reset)
{
    bool fresh = sensors.valid && sensors.sampled_ms <= now_ms
        && now_ms - sensors.sampled_ms <= GATE_SENSOR_MAX_AGE_MS;
    bool monotonic = !controller->init || now_ms >= controller->last_ms;
    bool passage_edge = sensors.passage && !controller->previous_passage;
    if (monotonic) {
        controller->last_ms = now_ms;
    }
    controller->init = true;
    controller->previous_passage = sensors.passage;

    /* The separate release request never authorizes powered movement. */
    gate_result stop_result = command == GATE_COMMAND_STOP ? GATE_STOPPED_RESULT : GATE_DENIED;
    if (command == GATE_NO_COMMAND) {
        stop_result = GATE_NO_RESULT;
    }
    if (!monotonic || !fresh || (sensors.at_open && sensors.at_closed) || !sensors.cutoff_ok
            || sensors.clearance < GATE_UNKNOWN || sensors.clearance > GATE_CLEAR
            || command < GATE_NO_COMMAND || command > GATE_COMMAND_STOP) {
        return stop(controller, GATE_FAULT, GATE_FAILED, stop_result, sensors.local_egress);
    }
    if (sensors.local_egress || command == GATE_COMMAND_STOP) {
        gate_state next = controller->state == GATE_INHIBITED ? GATE_INHIBITED : GATE_STOPPED;
        return stop(controller, next, GATE_STOPPED_RESULT, stop_result, sensors.local_egress);
    }
    if (local_reset) {
        if (moving(controller->state)) {
            return stop(controller, GATE_FAULT, GATE_FAILED, stop_result, false);
        }
        if (sensors.at_open != sensors.at_closed && sensors.clearance == GATE_CLEAR) {
            controller->state = sensors.at_open ? GATE_OPEN : GATE_CLOSED;
        }
        return output(controller, GATE_NO_RESULT, stop_result, false);
    }

    if (moving(controller->state)) {
        bool opening = controller->state == GATE_OPENING;
        bool at_origin = opening ? sensors.at_closed : sensors.at_open;
        bool at_target = opening ? sensors.at_open : sensors.at_closed;
        if (now_ms - controller->motion_started_ms >= GATE_MOTION_LIMIT_MS
                || (at_origin && controller->departure_seen)) {
            return stop(controller, GATE_FAULT, GATE_FAILED, stop_result, false);
        }
        if (!opening && sensors.clearance != GATE_CLEAR) {
            return stop(controller, GATE_STOPPED, GATE_OBSTACLE, stop_result, false);
        }
        if (!connected && !controller->local_motion) {
            return stop(controller, GATE_STOPPED, GATE_STOPPED_RESULT, stop_result, false);
        }
        if (at_target) {
            controller->state = opening ? GATE_OPEN : GATE_CLOSED;
            return output(controller, opening ? GATE_OPENED : GATE_CLOSED_RESULT, stop_result, false);
        }
        controller->departure_seen |= !at_origin;
        return output(controller, GATE_NO_RESULT, command == GATE_NO_COMMAND ? GATE_NO_RESULT : GATE_BUSY, false);
    }

    if ((controller->state == GATE_OPEN && !sensors.at_open)
            || (controller->state == GATE_CLOSED && !sensors.at_closed)) {
        return stop(controller, GATE_FAULT, GATE_FAILED, stop_result, false);
    }
    bool opening = controller->state == GATE_CLOSED && connected && command == GATE_COMMAND_OPEN;
    bool closing = controller->state == GATE_OPEN && ((connected && command == GATE_COMMAND_CLOSE)
        || (command == GATE_NO_COMMAND && passage_edge));
    if (closing && sensors.clearance != GATE_CLEAR) {
        return output(controller, GATE_NO_RESULT, command == GATE_NO_COMMAND ? GATE_NO_RESULT : GATE_OBSTACLE, false);
    }
    if (opening || closing) {
        controller->state = opening ? GATE_OPENING : GATE_CLOSING;
        controller->motion_started_ms = now_ms;
        controller->departure_seen = false;
        controller->local_motion = command == GATE_NO_COMMAND;
        return output(controller, GATE_NO_RESULT, command == GATE_NO_COMMAND ? GATE_NO_RESULT : GATE_STARTED, false);
    }
    return output(controller, GATE_NO_RESULT, stop_result, false);
}
