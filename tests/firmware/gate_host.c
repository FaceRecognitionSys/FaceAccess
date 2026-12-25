/* Private host test transport for the portable core. No physical I/O. */
#include "gate_controller.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    gate_controller gate;
    char line[256];
    gate_init(&gate);
    while (fgets(line, sizeof line, stdin)) {
        gate_sensors sensors;
        uint64_t now;
        unsigned values[10];
        char extra;
        int fields = sscanf_s(line, "%" SCNu64 " %" SCNu64 " %u %u %u %u %u %u %u %u %u %u %c",
            &now, &sensors.sampled_ms, &values[0], &values[1], &values[2], &values[3], &values[4],
            &values[5], &values[6], &values[7], &values[8], &values[9], &extra, (unsigned)sizeof extra);
        if (fields != 12 || values[0] > GATE_CLEAR || values[7] > GATE_COMMAND_STOP) {
            return 1;
        }
        for (unsigned index = 1; index < 10; ++index) {
            if (index != 7 && values[index] > 1) {
                return 1;
            }
        }
        sensors.clearance = (gate_clearance)values[0];
        sensors.valid = values[1] != 0;
        sensors.at_open = values[2] != 0;
        sensors.at_closed = values[3] != 0;
        sensors.cutoff_ok = values[4] != 0;
        sensors.passage = values[5] != 0;
        sensors.local_egress = values[6] != 0;
        gate_output result = gate_update(&gate, now, sensors, (gate_command)values[7], values[8] != 0, values[9] != 0);
        printf("%d %d %d %d %d\n", result.state, result.intent, result.motion_result,
               result.command_result, result.release_requested);
        fflush(stdout);
    }
    return 0;
}
