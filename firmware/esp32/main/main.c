#include "sdkconfig.h"
#include "esp_idf_version.h"
#include "esp_timer.h"
#include "board_profile.h"
#include "gate_monitor.h"

#include <stddef.h>

#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 7)
#error "FaceAccess requires ESP-IDF v5.5.7"
#endif

static gate_monitor monitor;

static uint64_t monotonic_ms(void)
{
    return (uint64_t)esp_timer_get_time() / 1000;
}

void app_main(void)
{
    gate_monitor_init(&monitor, monotonic_ms);
    gate_monitor_sample(&monitor, NULL, GATE_NO_COMMAND, false, false, false);
}
