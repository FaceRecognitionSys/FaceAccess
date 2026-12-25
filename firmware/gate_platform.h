#ifndef FACEACCESS_GATE_PLATFORM_H
#define FACEACCESS_GATE_PLATFORM_H

#include "gate_controller.h"

typedef uint64_t (*gate_clock_ms)(void);

typedef struct {
    gate_controller controller;
    gate_output snapshot;
    gate_clock_ms clock_ms;
} gate_platform;

void gate_platform_init(gate_platform *platform, gate_clock_ms clock_ms);
void gate_platform_sample(gate_platform *platform, gate_sensors sensors,
                          gate_command command, bool connected, bool reset);

#endif
