#include <assert.h>
#include <stdio.h>

#include "gate_platform.h"
#include "esp32/main/board_profile.h"

static uint64_t clock_ms(void)
{
    return 1;
}

int main(void)
{
    gate_platform platform;
    gate_platform_init(&platform, clock_ms);
    assert(platform.snapshot.intent == GATE_HOLD);
    assert(platform.snapshot.state == GATE_INHIBITED);
    gate_platform_sample(&platform, (gate_sensors){0}, GATE_COMMAND_OPEN, true, false);
    assert(platform.snapshot.state == GATE_FAULT && platform.snapshot.intent == GATE_HOLD);
    puts("Platform profile passed inhibited startup and rejected unproved entry");
    return 0;
}
