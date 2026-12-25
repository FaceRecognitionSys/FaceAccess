#ifndef FACEACCESS_GATE_CONTROLLER_H
#define FACEACCESS_GATE_CONTROLLER_H

#include <stdbool.h>
#include <stdint.h>

/* Simulation limits. Physical limits require independent bench validation. */
#define GATE_SENSOR_MAX_AGE_MS UINT64_C(100)
#define GATE_MOTION_LIMIT_MS UINT64_C(1000)

typedef enum {
    GATE_INHIBITED, GATE_CLOSED, GATE_OPEN, GATE_OPENING, GATE_CLOSING, GATE_STOPPED, GATE_FAULT
} gate_state;

typedef enum { GATE_HOLD, GATE_DRIVE_OPEN, GATE_DRIVE_CLOSE } gate_intent;
typedef enum { GATE_UNKNOWN, GATE_BLOCKED, GATE_CLEAR } gate_clearance;
typedef enum { GATE_NO_COMMAND, GATE_COMMAND_OPEN, GATE_COMMAND_CLOSE, GATE_COMMAND_STOP } gate_command;
typedef enum {
    GATE_NO_RESULT, GATE_STARTED, GATE_OPENED, GATE_CLOSED_RESULT, GATE_STOPPED_RESULT,
    GATE_OBSTACLE, GATE_FAILED, GATE_BUSY, GATE_DENIED
} gate_result;

typedef struct {
    uint64_t sampled_ms;
    gate_clearance clearance;
    bool valid, at_open, at_closed, cutoff_ok;
    bool passage, local_egress;
} gate_sensors;

typedef struct {
    gate_state state;
    uint64_t last_ms, motion_started_ms;
    bool init, departure_seen, previous_passage, local_motion;
} gate_controller;

typedef struct {
    gate_state state;
    gate_intent intent;
    gate_result motion_result, command_result;
    bool release_requested;
} gate_output;

void gate_init(gate_controller *controller);
gate_output gate_update(gate_controller *controller, uint64_t now_ms, gate_sensors sensors,
                        gate_command command, bool connected, bool local_reset);

#endif
