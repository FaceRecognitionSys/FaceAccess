idf_component_register(SRCS "main.c" "../../gate_controller.c" "../../gate_platform.c" "../../gate_monitor.c"
                       INCLUDE_DIRS "../.." REQUIRES esp_timer)
target_compile_features(${COMPONENT_LIB} PRIVATE c_std_17)
# ESP-IDF maps its project directory, while the portable sources live above it.
get_filename_component(faceaccess_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
target_compile_options(${COMPONENT_LIB} PRIVATE "-ffile-prefix-map=${faceaccess_root}=/FACEACCESS")
if(FACEACCESS_SENSOR_REGRESSION)
    target_sources(${COMPONENT_LIB} PRIVATE "../../../tests/firmware/gate_monitor_test.c")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE FACEACCESS_SENSOR_REGRESSION)
endif()
