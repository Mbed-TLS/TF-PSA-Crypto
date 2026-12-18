function(tfpsacrypto_build_program_macros src)
    get_filename_component(exe "${src}" NAME_WE)
    add_executable(${exe} "${src}")
    tf_psa_crypto_set_base_compile_options(${exe})
    add_dependencies(${programs_target} ${exe})
    target_include_directories(${exe} PRIVATE ${PROJECT_SOURCE_DIR}/macros)
    if ("${src}" MATCHES "/ct_condition_[^\\/]*$")
        target_include_directories(${exe} PRIVATE
            ${PROJECT_BINARY_DIR}/include
            ${PROJECT_SOURCE_DIR}/include
            ${PROJECT_SOURCE_DIR}/drivers/builtin/include)
    endif()
endfunction()

file(GLOB programs *.c)

foreach(src IN LISTS programs)
    tfpsacrypto_build_program_macros(${src})
endforeach()
