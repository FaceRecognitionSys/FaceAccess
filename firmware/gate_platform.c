#include "gate_platform.h"

void gate_platform_init(gate_platform *platform, gate_clock_ms clock_ms)
{
    *platform = (gate_platform){.clock_ms = clock_ms};
    gate_init(&platform->controller);
}

void gate_platform_sample(gate_platform *platform, gate_sensors sensors,
                          gate_command command, bool connected, bool reset)
{
    platform->snapshot = gate_update(&platform->controller, platform->clock_ms(),
                                    sensors, command, connected, reset);
}
