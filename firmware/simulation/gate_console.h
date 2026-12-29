#ifndef FACEACCESS_SIMULATION_GATE_CONSOLE_H
#define FACEACCESS_SIMULATION_GATE_CONSOLE_H

/* QEMU regression only. The same private numeric samples and replies as
 * tests/firmware/gate_host.c. No network authority or actuator driver. */
#include "gate_supervisor.h"
#include "esp_rom_uart.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>

static uint64_t simulation_ms;

static uint64_t simulation_clock(void)
{
    return simulation_ms;
}

/* Parse one bounded, unsigned sample without conversion wrap or partial use. */
static bool read_cycle(uint64_t values[12])
{
    unsigned field = 0;
    bool digit = false;
    for (unsigned length = 0; length < 96; ++length) {
        uint8_t c;
        while (esp_rom_output_rx_one_char(&c) != 0) {
            vTaskDelay(1);
        }
        if (c >= '0' && c <= '9') {
            unsigned n = c - '0';
            if (values[field] > (UINT64_MAX - n) / 10) {
                return false;
            }
            values[field] = values[field] * 10 + n;
            digit = true;
            continue;
        }
        if (!digit || (field >= 2 && values[field] >
                (field == 2 ? GATE_CLEAR : field == 9 ? GATE_COMMAND_STOP : 1))) {
            return false;
        }
        if (c == '\n') {
            return field == 11;
        }
        if (c != ' ' || field == 11) {
            return false;
        }
        ++field;
        digit = false;
    }
    return false;
}

static void gate_console(void)
{
    gate_supervisor supervisor;
    supervisor_init(&supervisor, simulation_clock);
    puts("FACEACCESS CYCLE READY");
    fflush(stdout);
    for (;;) {
        uint64_t v[12] = {0};
        if (!read_cycle(v)) {
            /* Retire the stream on any framing error. Never resynchronize
             * an unread suffix into a command. */
            supervisor_cycle(&supervisor, NULL, GATE_NO_COMMAND, false, false, false);
            puts("FACEACCESS CYCLE INHIBITED");
            fflush(stdout);
            return;
        }
        simulation_ms = v[0];
        gate_feedback feedback = {
            .sampled_ms = v[1],
            .beam_clear = v[2] == GATE_CLEAR ? GATE_SIGNAL_ON :
                          v[2] == GATE_BLOCKED ? GATE_SIGNAL_OFF : GATE_SIGNAL_UNKNOWN,
            .powered = v[3] != 0, .beam_proved = v[3] != 0,
            .at_open = v[4] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
            .at_closed = v[5] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
            .cutoff_ok = v[6] ? GATE_SIGNAL_ON : GATE_SIGNAL_OFF,
            .passage = v[7] != 0
        };
        gate_output result = supervisor_cycle(&supervisor, &feedback, (gate_command)v[9],
                                               v[10] != 0, v[11] != 0, v[8] != 0);
        printf("%d %d %d %d %d\n", result.state, result.intent, result.motion_result,
               result.command_result, result.release_requested);
        fflush(stdout);
    }
}
#endif
