cmake_minimum_required(VERSION 3.25)
project(hybrid-kem-c VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
add_compile_options(-Wall -Wextra -Wpedantic -Werror)

find_package(liboqs 0.16.0 REQUIRED)
find_package(OpenSSL 3.5 REQUIRED)

enable_testing()

# LIBRARIES

# hkem library
add_library(hkem STATIC src/hkem.c)
target_include_directories(hkem PUBLIC include)
target_link_libraries(hkem PUBLIC OQS::oqs OpenSSL::Crypto)

# mlkem library (ML-KEM-768)
add_library(mlkem STATIC
    src/mlkem/fq.c
    src/mlkem/ntt.c
    src/mlkem/keccak.c
    src/mlkem/fips202.c
    src/mlkem/sample.c
    src/mlkem/encode.c
)
target_include_directories(mlkem PUBLIC include PRIVATE src/mlkem)

# Shared test helpers, compiled once
add_library(test_util STATIC tests/test_util.c)
target_link_libraries(test_util PUBLIC OQS::oqs)

# TESTS & BENCHMARKS

# oqs mlkem tests
foreach(name IN ITEMS roundtrip mismatch tamper interop)
  add_executable(test_oqs_mlkem_${name} tests/test_oqs_mlkem_${name}.c)
  target_link_libraries(test_oqs_mlkem_${name} PRIVATE test_util)
  add_test(NAME oqs_mlkem_${name} COMMAND test_oqs_mlkem_${name})
endforeach()
target_link_libraries(test_oqs_mlkem_interop PRIVATE OpenSSL::Crypto)

# hkem tests and bench

# hkem_roundtrip
add_executable(test_hkem_roundtrip tests/test_hkem_roundtrip.c)
target_link_libraries(test_hkem_roundtrip PRIVATE hkem)
add_test(NAME hkem_roundtrip COMMAND test_hkem_roundtrip)

# hkem_x25519_zero
add_executable(test_hkem_x25519_zero tests/test_hkem_x25519_zero.c)
target_include_directories(test_hkem_x25519_zero PRIVATE src)
target_link_libraries(test_hkem_x25519_zero PRIVATE hkem)
add_test(NAME hkem_x25519_zero COMMAND test_hkem_x25519_zero)

# hkem_null_args
add_executable(test_hkem_null_args tests/test_hkem_null_args.c)
target_link_libraries(test_hkem_null_args PRIVATE hkem)
add_test(NAME hkem_null_args COMMAND test_hkem_null_args)

# hkem_vectors
add_executable(test_hkem_vectors tests/test_hkem_vectors.c)
target_link_libraries(test_hkem_vectors PRIVATE hkem)
add_test(NAME hkem_vectors COMMAND test_hkem_vectors)

# hkem_tamper
add_executable(test_hkem_tamper tests/test_hkem_tamper.c)
target_link_libraries(test_hkem_tamper PRIVATE hkem)
add_test(NAME hkem_tamper COMMAND test_hkem_tamper)

# hkem_alias
add_executable(test_hkem_alias tests/test_hkem_alias.c)
target_link_libraries(test_hkem_alias PRIVATE hkem)
add_test(NAME hkem_alias COMMAND test_hkem_alias)

# hkem_ct
option(HKEM_CT_TEST "Build and run the ctgrind test under Valgrind" OFF)
if (HKEM_CT_TEST)
    find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
    find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
    add_executable(test_hkem_ct tests/test_hkem_ct.c)
    target_include_directories(test_hkem_ct SYSTEM PRIVATE
                               ${VALGRIND_INCLUDE_DIR})
    target_link_libraries(test_hkem_ct PRIVATE hkem)
    add_test(NAME test_hkem_ct
             COMMAND ${VALGRIND_EXECUTABLE} --error-exitcode=1
                     --track-origins=yes
                     --suppressions=${CMAKE_SOURCE_DIR}/tests/ct.supp
                     $<TARGET_FILE:test_hkem_ct>)
endif()

# hkem_bench
add_executable(bench_hkem bench/bench_hkem.c)
target_link_libraries(bench_hkem PRIVATE hkem)

# mlkem tests

# mlkem_fq
add_executable(test_mlkem_fq tests/test_mlkem_fq.c)
target_include_directories(test_mlkem_fq PRIVATE src/mlkem)
target_link_libraries(test_mlkem_fq PRIVATE mlkem)
add_test(NAME mlkem_fq COMMAND test_mlkem_fq)

# mlkem_ntt
add_executable(test_mlkem_ntt tests/test_mlkem_ntt.c)
target_include_directories(test_mlkem_ntt PRIVATE src/mlkem)
target_link_libraries(test_mlkem_ntt PRIVATE mlkem)
add_test(NAME mlkem_ntt COMMAND test_mlkem_ntt)

# mlkem_fips202
add_executable(test_mlkem_fips202 tests/test_mlkem_fips202.c)
target_include_directories(test_mlkem_fips202 PRIVATE src/mlkem)
target_link_libraries(test_mlkem_fips202 PRIVATE mlkem OpenSSL::Crypto)
add_test(NAME mlkem_fips202 COMMAND test_mlkem_fips202)

# mlkem_convert
add_executable(test_mlkem_convert tests/test_mlkem_convert.c)
target_include_directories(test_mlkem_convert PRIVATE src/mlkem)
target_link_libraries(test_mlkem_convert PRIVATE mlkem)
add_test(NAME mlkem_convert COMMAND test_mlkem_convert)

# mlkem_sample
add_executable(test_mlkem_sample tests/test_mlkem_sample.c)
target_include_directories(test_mlkem_sample PRIVATE src/mlkem)
target_link_libraries(test_mlkem_sample PRIVATE mlkem)
add_test(NAME mlkem_sample COMMAND test_mlkem_sample)

# mlkem_encode
add_executable(test_mlkem_encode tests/test_mlkem_encode.c)
target_include_directories(test_mlkem_encode PRIVATE src/mlkem)
target_link_libraries(test_mlkem_encode PRIVATE mlkem)
add_test(NAME mlkem_encode COMMAND test_mlkem_encode)

# Lint targets (QUAL-06, QUAL-07)
find_program(CPPCHECK_EXE cppcheck)
find_program(CLANG_TIDY_EXE clang-tidy)
set(MISRA_RULE_TEXTS "" CACHE FILEPATH "Local MISRA headlines file")

get_target_property(OQS_INC OQS::oqs INTERFACE_INCLUDE_DIRECTORIES)
list(TRANSFORM OQS_INC PREPEND "-I")

# MISRA scope: library sources only, from M1 (CODING-STANDARD section 2)
set(MISRA_SOURCES
    ${CMAKE_SOURCE_DIR}/src/hkem.c
    # TODO: Enable once K-PKE calls the NTT (Rules 2.5 and 8.7 until then):
    # ${CMAKE_SOURCE_DIR}/src/mlkem/fq.c
    # ${CMAKE_SOURCE_DIR}/src/mlkem/ntt.c
    # ${CMAKE_SOURCE_DIR}/src/mlkem/keccak.c
    # ${CMAKE_SOURCE_DIR}/src/mlkem/fips202.c
    # ${CMAKE_SOURCE_DIR}/src/mlkem/sample.c
    # ${CMAKE_SOURCE_DIR}/src/mlkem/encode.c
)

# clang-tidy cert-*: tests
set(TIDY_SOURCES
    ${CMAKE_SOURCE_DIR}/tests/test_oqs_mlkem_roundtrip.c
    ${CMAKE_SOURCE_DIR}/tests/test_oqs_mlkem_mismatch.c
    ${CMAKE_SOURCE_DIR}/tests/test_oqs_mlkem_tamper.c
    ${CMAKE_SOURCE_DIR}/tests/test_util.c
    ${CMAKE_SOURCE_DIR}/tests/test_oqs_mlkem_interop.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_roundtrip.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_x25519_zero.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_null_args.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_vectors.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_tamper.c
    ${CMAKE_SOURCE_DIR}/tests/test_hkem_alias.c
    ${CMAKE_SOURCE_DIR}/bench/bench_hkem.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_fq.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_ntt.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_fips202.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_convert.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_sample.c
    ${CMAKE_SOURCE_DIR}/tests/test_mlkem_encode.c
)

if(CPPCHECK_EXE AND MISRA_SOURCES)
  file(WRITE ${CMAKE_BINARY_DIR}/misra.json
    "{\"script\": \"misra.py\", "
    "\"args\": [\"--rule-texts=${MISRA_RULE_TEXTS}\"]}\n")
  add_custom_target(misra
    COMMAND ${CPPCHECK_EXE} --std=c11 --enable=style --max-configs=1
            --error-exitcode=1 --inline-suppr
            --addon=${CMAKE_BINARY_DIR}/misra.json
            --suppress=*:*/oqs/include/*
            --suppress=*:${OPENSSL_INCLUDE_DIR}/*
            -I ${CMAKE_SOURCE_DIR}/include ${OQS_INC}
            -I ${CMAKE_SOURCE_DIR}/src/mlkem
            -I ${OPENSSL_INCLUDE_DIR} ${MISRA_SOURCES}
    COMMAND_EXPAND_LISTS VERBATIM)
endif()

if(CLANG_TIDY_EXE)
  add_custom_target(tidy
    COMMAND ${CLANG_TIDY_EXE} -p ${CMAKE_BINARY_DIR}
            --checks=-*,cert-* ${TIDY_SOURCES}
    COMMAND_EXPAND_LISTS VERBATIM)
endif()
