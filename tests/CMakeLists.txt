# Native test suite: the conformance vector runner + focused unit tests.
# Every test links the `silroot` library (core + transport + host port).

function(silroot_add_test name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE silroot)
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    if(SILROOT_SANITIZE)
        target_compile_options(${name} PRIVATE -fsanitize=address,undefined -g)
        target_link_options(${name} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()

silroot_add_test(silroot_conformance conformance.c vecjson.c)
silroot_add_test(silroot_test_canonical unit_canonical.c)
silroot_add_test(silroot_test_parser unit_parser.c)
silroot_add_test(silroot_test_module unit_module.c)

if(SILROOT_VECTORS_DIR)
    target_compile_definitions(silroot_conformance PRIVATE
        SR_VECTORS_DIR="${SILROOT_VECTORS_DIR}")
    add_test(NAME conformance COMMAND silroot_conformance "${SILROOT_VECTORS_DIR}")
else()
    add_test(NAME conformance COMMAND silroot_conformance)
endif()
add_test(NAME unit_canonical COMMAND silroot_test_canonical)
add_test(NAME unit_parser     COMMAND silroot_test_parser)
add_test(NAME unit_module     COMMAND silroot_test_module)

# Aggregate target named in the firmware brief: builds the core + host port +
# the vector runner (and the unit tests).
add_custom_target(silroot_native_tests
    DEPENDS silroot_conformance silroot_test_canonical
            silroot_test_parser silroot_test_module)
