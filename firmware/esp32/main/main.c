#include "sdkconfig.h"
#include "esp_idf_version.h"
#include "esp_timer.h"
#include "board_profile.h"
#include "gate_monitor.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 7)
#error "FaceAccess requires ESP-IDF v5.5.7"
#endif

static gate_monitor monitor;

#ifdef FACEACCESS_SENSOR_REGRESSION
#include "simulation/gate_console.h"
void gate_monitor_verify(void);
#endif

static uint64_t monotonic_ms(void)
{
    return (uint64_t)esp_timer_get_time() / 1000;
}

void app_main(void)
{
    gate_monitor_init(&monitor, monotonic_ms);
    if (monitor.platform.snapshot.state != GATE_INHIBITED || monitor.platform.snapshot.intent != GATE_HOLD) {
        abort();
    }
    gate_monitor_sample(&monitor, NULL, GATE_NO_COMMAND, false, false, false);
    if (monitor.platform.snapshot.state != GATE_FAULT || monitor.platform.snapshot.intent != GATE_HOLD) {
        abort();
    }
    printf("FACEACCESS BOOT PASS %s pins %d,%d,%d,%d,%d\n",
           CONFIG_IDF_TARGET, BOARD_OPEN, BOARD_CLOSED, BOARD_OBSTACLE, BOARD_CUTOFF, BOARD_PROOF);
#ifdef FACEACCESS_SENSOR_REGRESSION
    gate_monitor_verify();
    puts("FACEACCESS SENSOR PASS");
    gate_console();
#endif
    fflush(stdout);
}
