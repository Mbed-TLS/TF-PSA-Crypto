# components-psasim.sh
#
# Copyright The Mbed TLS Contributors
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

# This file contains test components that are executed by all.sh

################################################################
#### Remote Procedure Call PSA Testing
################################################################

# Helper function for controlling (start & stop) the psasim server.
# The optional second argument is the directory where clients run.
helper_psasim_server() {
    OPERATION=$1
    local test_dir=${2:-tests}
    local psasim_test_dir="$PWD/$PSASIM_PATH/test"
    if [ "$OPERATION" == "start" ]; then
        msg "start server in $test_dir"
        (
            cd "$test_dir"
            "$psasim_test_dir/start_server.sh"
        )
    else
        msg "terminate server in $test_dir"
        (
            # Stop the server and clear message queues and temporary files.
            cd "$test_dir"
            "$psasim_test_dir/kill_servers.sh"
        )
    fi
}

component_test_psasim() {
    msg "build server library and application"
    helper_psasim_config server
    helper_psasim_build server

    helper_psasim_cleanup_before_client

    msg "build library for client"
    helper_psasim_config client
    helper_psasim_build client

    msg "check client PSA initialization symbols"
    local loc_nm
    loc_nm=$(sed -n 's/^CMAKE_NM:FILEPATH=//p' "$PSASIM_PATH/client_libs/CMakeCache.txt")
    "$loc_nm" -g "$PSASIM_PATH/client_libs/libpsaclient.a" | grep -E ' T _?psa_crypto_init$'
    "$loc_nm" -g "$PSASIM_PATH/client_libs/libtfpsacrypto.a" | not grep -E ' T _?psa_crypto_init$'

    msg "build basic psasim client"
    make -C $PSASIM_PATH CFLAGS="$ASAN_CFLAGS" LDFLAGS="$ASAN_CFLAGS" test/psa_client_base
    msg "test basic psasim client"
    $PSASIM_PATH/test/run_test.sh psa_client_base

    msg "build full psasim client"
    make -C $PSASIM_PATH CFLAGS="$ASAN_CFLAGS" LDFLAGS="$ASAN_CFLAGS" test/psa_client_full
    msg "test full psasim client"
    $PSASIM_PATH/test/run_test.sh psa_client_full

    helper_psasim_server kill
    make -C $PSASIM_PATH clean
}

component_test_suite_with_psasim()
{
    msg "build server library and application"
    helper_psasim_config server
    # Modify server's library configuration here (if needed)
    helper_psasim_build server

    helper_psasim_cleanup_before_client

    msg "build client library"
    helper_psasim_config client
    # PAKE functions are still unsupported from PSASIM
    scripts/config.py unset PSA_WANT_ALG_JPAKE
    scripts/config.py unset MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED
    # CMake below builds tfpsacrypto alongside the suites; only build the wrappers here.
    make -C "$PSASIM_PATH" CFLAGS="$ASAN_CFLAGS" LDFLAGS="$ASAN_CFLAGS" client_libs/libpsaclient
    not test -e "$PSASIM_PATH/client_libs/libtfpsacrypto.a"

    # psasim takes an extremely long execution time on some test suites so we
    # exclude them from the list.
    SKIP_TEST_SUITES="constant_time_hmac,lmots,lms"
    export SKIP_TEST_SUITES

    msg "build test suites"
    local build_dir="$OUT_OF_SOURCE_DIR/build"
    # When linking test executables, CMAKE_C_STANDARD_LIBRARIES places the
    # client archive after the objects and libraries that reference it.
    # CMAKE_EXE_LINKER_FLAGS would place it before the objects, so the linker
    # could skip the required client implementations.
    cmake -S . -B "$build_dir" \
        -DCMAKE_BUILD_TYPE=None \
        -DCMAKE_C_FLAGS="$ASAN_CFLAGS" \
        -DCMAKE_EXE_LINKER_FLAGS="$ASAN_CFLAGS" \
        -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=ON \
        -DCMAKE_C_STANDARD_LIBRARIES="$PWD/$PSASIM_PATH/client_libs/libpsaclient.a" \
        -DSKIP_TEST_SUITES="$SKIP_TEST_SUITES"
    cmake --build "$build_dir"

    msg "check client PSA initialization symbols"
    local loc_nm
    loc_nm=$(sed -n 's/^CMAKE_NM:FILEPATH=//p' "$build_dir/CMakeCache.txt")
    "$loc_nm" -g "$PSASIM_PATH/client_libs/libpsaclient.a" | grep -E ' T _?psa_crypto_init$'
    "$loc_nm" -g "$build_dir/core/libtfpsacrypto.a" | not grep -E ' T _?psa_crypto_init$'

    helper_psasim_server start "$build_dir/tests"

    msg "run test suites"
    (cd "$build_dir" && ctest --output-on-failure)

    helper_psasim_server kill "$build_dir/tests"
    make -C "$PSASIM_PATH" clean
}
