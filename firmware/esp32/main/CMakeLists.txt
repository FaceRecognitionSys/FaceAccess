idf_component_register(SRCS "main.c" "../../gate_controller.c" "../../gate_platform.c" "../../gate_monitor.c"
                       INCLUDE_DIRS "../.." REQUIRES esp_timer)
target_compile_features(${COMPONENT_LIB} PRIVATE c_std_17)
if(FACEACCESS_SENSOR_REGRESSION)
    target_sources(${COMPONENT_LIB} PRIVATE "../../../tests/firmware/gate_monitor_test.c")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE FACEACCESS_SENSOR_REGRESSION)
endif()
