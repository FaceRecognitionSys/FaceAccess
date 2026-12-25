#include "sdkconfig.h"
#include "esp_idf_version.h"
#include "esp_timer.h"
#include "board_profile.h"
#include "gate_platform.h"

#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 7)
#error "FaceAccess requires ESP-IDF v5.5.7"
#endif

static gate_platform platform;

static uint64_t monotonic_ms(void)
{
    return (uint64_t)esp_timer_get_time() / 1000;
}

void app_main(void)
{
    gate_platform_init(&platform, monotonic_ms);
    gate_platform_sample(&platform, (gate_sensors){0}, GATE_NO_COMMAND, false, false);
}
