# For MSVC_RUNTIME_LIBRARY
cmake_minimum_required(VERSION 3.15)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR "In-tree builds are not supported. Run CMake from a separate directory: cmake -B build")
endif()

set(BUILD_RPATH_USE_ORIGIN true)

# Detect whether capstone is compiled as top-level or a subdirectory
set(PROJECT_IS_TOP_LEVEL OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(PROJECT_IS_TOP_LEVEL ON)

    # Enable folder support
    set_property(GLOBAL PROPERTY USE_FOLDERS ON)
endif()

# https://cmake.org/cmake/help/latest/policy/CMP0042.html
cmake_policy(SET CMP0042 NEW)

# Check if VERSION is provided externally, otherwise default to 6.0.0
if(NOT DEFINED PROJECT_VERSION OR PROJECT_VERSION STREQUAL "")
    set(PROJECT_VERSION "6.0.0")
endif()

# Remove the 'v' prefix if it exists and extract the major, minor, and patch versions
string(REGEX MATCH "^[vV]?([0-9]+\\.[0-9]+\\.[0-9]+)" _ "${PROJECT_VERSION}")
set(PROJECT_VERSION_BASE ${CMAKE_MATCH_1})

# Use PROJECT_VERSION directly for CPack
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})

# Set the project version without the pre-release identifier
project(capstone VERSION ${PROJECT_VERSION_BASE})
# Print the values of PROJECT_VERSION and PROJECT_VERSION_BASE
message(STATUS "PROJECT_VERSION: ${CPACK_PACKAGE_VERSION} CAPSTONE_VERSION: ${PROJECT_VERSION_BASE}")

set(UNIX_COMPILER_OPTIONS -Werror -Wall -Warray-bounds -Wshift-negative-value -Wreturn-type -Wformat -Wmissing-braces -Wunused-function -Warray-bounds -Wunused-variable -Wparentheses -Wint-in-bool-context -Wmisleading-indentation)

# maybe-uninitialized is only supported by newer versions of GCC.
# Unfortunately, it is pretty unreliable and reports wrong results.
# So we disable it for all compilers versions which support it.
include(CheckCCompilerFlag)
check_c_compiler_flag("-Wno-maybe-uninitialized" SUPPORTS_MU)
check_c_compiler_flag("-Wshadow=local" SUPPORTS_SHADOWING)
check_c_compiler_flag("-Wsometimes-uninitialized" SUPPORTS_SUNINIT)

if (SUPPORTS_MU)
    set(UNIX_COMPILER_OPTIONS ${UNIX_COMPILER_OPTIONS} -Wno-maybe-uninitialized)
endif()

if (SUPPORTS_SHADOWING)
    set(UNIX_COMPILER_OPTIONS ${UNIX_COMPILER_OPTIONS} -Wshadow=local)
endif()

if (SUPPORTS_SUNINIT)
    set(UNIX_COMPILER_OPTIONS ${UNIX_COMPILER_OPTIONS} -Wsometimes-uninitialized)
endif()

if (MSVC)
    add_compile_options(/W1 /w14189)
else()
    add_compile_options(${UNIX_COMPILER_OPTIONS})
endif()


# to configure the options specify them in the command line or change them in the cmake UI.
# Don't edit the makefile!
option(CAPSTONE_BUILD_SHARED_LIBS "Build shared library" OFF)
option(CAPSTONE_BUILD_STATIC_LIBS "Build static library" ON)
option(CAPSTONE_BUILD_STATIC_MSVC_RUNTIME "Embed static MSVC runtime (Windows only). Always set if CAPSTONE_BUILD_SHARED_LIBS=ON" ${CAPSTONE_BUILD_SHARED_LIBS})
option(CAPSTONE_BUILD_MACOS_THIN "Disable universal2 builds on macOS" OFF)
option(CAPSTONE_BUILD_DIET "Build diet library" OFF)
option(CAPSTONE_BUILD_LEGACY_TESTS "Build legacy tests" ${PROJECT_IS_TOP_LEVEL})
option(CAPSTONE_BUILD_CSTOOL "Build cstool" ${PROJECT_IS_TOP_LEVEL})
option(CAPSTONE_BUILD_CSTEST "Build cstest" OFF)
option(CAPSTONE_USE_DEFAULT_ALLOC "Use default memory allocation functions" ON)
option(CAPSTONE_USE_ARCH_REGISTRATION "Use explicit architecture registration" OFF)
option(CAPSTONE_ARCHITECTURE_DEFAULT "Whether architectures are enabled by default" ON)
option(CAPSTONE_DEBUG "Whether to enable extra debug assertions (enabled with CMAKE_BUILD_TYPE=Debug)" OFF)
option(CAPSTONE_ASSERTION_WARNINGS "Disables some asserts and warns instead when hit. Does not disable all asserts." OFF)
option(CAPSTONE_INSTALL "Generate install target" ${PROJECT_IS_TOP_LEVEL})
option(ENABLE_ASAN "Enable address sanitizer" OFF)
option(ENABLE_MSAN "Enable memory sanitizer" OFF)
option(ENABLE_COVERAGE "Enable test coverage" OFF)

if (NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_STATIC_LIBS)
    FATAL_ERROR("CAPSTONE_BUILD_SHARED_LIBS and CAPSTONE_BUILD_STATIC_LIBS are both unset. Nothing to build.")
endif()

if (ENABLE_ASAN AND ENABLE_MSAN)
    message(FATAL_ERROR "ASAN and MSAN cannot be enabled at the same time. They are not compatible.")
endif()

if (ENABLE_ASAN)
    message("Enabling ASAN")
    add_definitions(-DASAN_ENABLED)
    add_compile_options(-fsanitize=address,undefined)
    add_link_options(-fsanitize=address,undefined)
endif()

if (ENABLE_MSAN)
    message("Enabling MSAN")
    if (NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        message(WARNING "CC compiler is NOT Clang. MSAN maybe isn't supported.")
    endif()
    add_definitions(-DMSAN_ENABLED)
    add_compile_options(-fsanitize=memory)
    add_link_options(-fsanitize=memory)
endif()

if (ENABLE_COVERAGE)
    message("Enabling COVERAGE")
    add_compile_options(--coverage)
    add_link_options(--coverage)
endif()

# If building for OSX it's best to allow CMake to handle building both architectures
if(APPLE AND NOT CAPSTONE_BUILD_MACOS_THIN)
    set(CMAKE_OSX_ARCHITECTURES "x86_64;arm64")
endif()

set(SUPPORTED_ARCHITECTURES ARM AARCH64 M68K MIPS PPC SPARC SYSTEMZ XCORE X86 TMS320C64X M680X EVM MOS65XX WASM BPF RISCV SH TRICORE ALPHA HPPA LOONGARCH XTENSA ARC)
set(SUPPORTED_ARCHITECTURE_LABELS ARM AARCH64 M68K MIPS PowerPC Sparc SystemZ XCore x86 TMS320C64x M680x EVM MOS65XX WASM BPF RISCV SH TriCore Alpha HPPA LoongArch Xtensa ARC)

# If building for OSX it's best to allow CMake to handle building both architectures
if(APPLE AND NOT CAPSTONE_BUILD_MACOS_THIN)
    # The cibuildwheel on Github Actions sets this env variable
    # with the architecture flags it wants to build for.
    if(DEFINED ENV{ARCHFLAGS})
        if("$ENV{ARCHFLAGS}" STREQUAL "-arch arm64 -arch x86_64")
            set(CMAKE_OSX_ARCHITECTURES "x86_64;arm64")
        elseif("$ENV{ARCHFLAGS}" STREQUAL "-arch arm64")
            set(CMAKE_OSX_ARCHITECTURES "arm64")
        elseif("$ENV{ARCHFLAGS}" STREQUAL "-arch x86_64")
            set(CMAKE_OSX_ARCHITECTURES "x86_64")
        endif()
    else()
        set(CMAKE_OSX_ARCHITECTURES "x86_64;arm64")
    endif()
endif()

list(LENGTH SUPPORTED_ARCHITECTURES count)
math(EXPR count "${count}-1")
# create options controlling whether support for a particular architecture is needed
set(capstone_enabled_architectures)
foreach(i RANGE ${count})
    list(GET SUPPORTED_ARCHITECTURES ${i} supported_architecture)
    list(GET SUPPORTED_ARCHITECTURE_LABELS ${i} supported_architecture_label)
    option("CAPSTONE_${supported_architecture}_SUPPORT" "${supported_architecture_label} support" ${CAPSTONE_ARCHITECTURE_DEFAULT})
    if(CAPSTONE_${supported_architecture}_SUPPORT)
        list(APPEND capstone_enabled_architectures "${supported_architecture}")
    endif()
endforeach()

if(capstone_enabled_architectures STREQUAL "X86")
    add_compile_definitions(CAPSTONE_X86_ONLY)
    # Classify i386 register and memory operand forms with the opcode lookup.
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
       AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_X86_REDUCE
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
        set_property(SOURCE arch/X86/X86Vex32Output.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_I386_MODRM_PLANS>")
        if(NOT CAPSTONE_X86_ATT_DISABLE)
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
                add_compile_definitions("$<$<CONFIG:Release>:CAPSTONE_X86_PRESERVE_FIXED_RECORD>")
            else()
                set_property(SOURCE arch/X86/X86PublicOutput.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_REAL_MODE_FULL_BODY>")
            endif()
        endif()
    endif()
elseif(capstone_enabled_architectures STREQUAL "MIPS;X86")
    add_compile_definitions(CAPSTONE_X86_MIPS_ONLY)
elseif(capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;X86")
    add_compile_definitions(CAPSTONE_ARM_AARCH64_MIPS_X86)
elseif(capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$"
       AND NOT CAPSTONE_BUILD_DIET)
        add_compile_definitions(CAPSTONE_ARM_FORMAT_PUNCTUATION_X64)
        set(capstone_arm_char_source arch/ARM/ARMFormattedChar.c)
        if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
           AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19)
            set_property(SOURCE arch/ARM/ARMInstPrinter.c arch/ARM/ARMFormattedChar.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_ARM_IMM12_NUMBER>")
        endif()
    endif()
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
       AND NOT CAPSTONE_BUILD_DIET AND CMAKE_SYSTEM_NAME STREQUAL "Linux"
       AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set_property(SOURCE arch/RISCV/RISCVMapping.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_RISCV_REUSE_OPERAND_ROW>")
    endif()
    # Linux x86-64 retains its inlined initialization for MIPS text throughput.
    if(CMAKE_C_COMPILER_ID MATCHES "Clang" AND CMAKE_SIZEOF_VOID_P EQUAL 8
       AND (CMAKE_SYSTEM_NAME STREQUAL "Darwin" OR
            (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")))
        add_compile_definitions(CAPSTONE_MIXED_CONSTRUCTED_OPERANDS)
        set(capstone_storage_source MCInstStorage.c)
    endif()
endif()

if(capstone_enabled_architectures STREQUAL "XCORE")
    add_compile_definitions(CAPSTONE_XCORE_ONLY)
endif()

if(capstone_enabled_architectures STREQUAL "ARM")
    add_compile_definitions(CAPSTONE_ARM_ONLY CAPSTONE_ARM_COPY_OPERAND_DEFAULTS CAPSTONE_ARM_INIT_CONSTRUCTED_OPERANDS)
    # These two callers select real or alias operands during each ARM print.
    if(NOT CAPSTONE_BUILD_DIET AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
        set_property(SOURCE arch/ARM/ARMInstPrinter.c arch/ARM/ARMMapping.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_ARM_INLINE_ALIAS_DETAILS>")
        if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS)
            set_property(SOURCE arch/ARM/ARMInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_ARM_IMM12_SUFFIX>")
        endif()
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
            set_property(SOURCE arch/ARM/ARMInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_ARM_CONDITION_WIDTH>")
        endif()
    endif()
endif()

if(capstone_enabled_architectures STREQUAL "MIPS")
    add_compile_definitions(CAPSTONE_MIPS_ONLY)
    if(NOT CAPSTONE_BUILD_DIET AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "GNU"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 14
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        add_compile_definitions("$<$<CONFIG:Release>:CAPSTONE_MIPS_IDENTITY_OPERAND_INDEX>")
    endif()
endif()

if(capstone_enabled_architectures STREQUAL "PPC")
    add_compile_definitions(CAPSTONE_USE_DIRECT_INT32_OUTPUT)
endif()

if(capstone_enabled_architectures STREQUAL "SYSTEMZ")
    add_compile_definitions(CAPSTONE_SYSTEMZ_DEDICATED_MAPPING)
endif()

if(capstone_enabled_architectures STREQUAL "SPARC")
    add_compile_definitions(CAPSTONE_SPARC_ONLY)
endif()

if(capstone_enabled_architectures STREQUAL "LOONGARCH")
    add_compile_definitions(CAPSTONE_LOONGARCH_DEDICATED_MAPPING)
endif()

if(capstone_enabled_architectures STREQUAL "PPC")
    add_compile_definitions(CAPSTONE_PPC_INIT_CONSTRUCTED_OPERANDS CAPSTONE_PPC_PRIMARY_DISPATCH CAPSTONE_PPC_DEDICATED_MAPPING)
endif()

if(capstone_enabled_architectures STREQUAL "RISCV")
    add_compile_definitions(CAPSTONE_RISCV_INIT_CONSTRUCTED_OPERANDS CAPSTONE_RISCV_ONLY)
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        add_compile_definitions("$<$<CONFIG:Release>:RISCV_PACKED_WRITEBACK>")
    endif()
    # In the dedicated static library, these compilers inline the expansion's
    # checked operand copies well on their respective hosts.
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SIZEOF_VOID_P EQUAL 8)
        if((CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18
            AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
           OR (CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13
            AND CMAKE_C_COMPILER_VERSION VERSION_LESS 14 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$"))
            set_property(SOURCE arch/RISCV/RISCVInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_INLINE_EXPANSION_COPY>")
        endif()
    endif()
    # On AArch64 Clang the dedicated printer avoids a mapping call for text-only
    # operands and tests the requested detail view once for detailed output.
    if(NOT CAPSTONE_BUILD_DIET AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        add_compile_definitions("$<$<CONFIG:Release>:CAPSTONE_RISCV_INLINE_OPERAND_DETAILS>"
                                "$<$<CONFIG:Release>:CAPSTONE_RISCV_SCAN_COMPRESSED_UPPER>")
    endif()
    # Fixed-width implicit counts improve detailed decoding in this configuration.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        add_compile_definitions(CAPSTONE_RISCV_SHORT_IMPLICIT_LISTS)
    endif()
endif()

# These dedicated readers can split an alias mnemonic without moving its leading tab.
if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
   AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
   AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
   AND CMAKE_SIZEOF_VOID_P EQUAL 8
   AND ((capstone_enabled_architectures STREQUAL "PPC" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
     OR (capstone_enabled_architectures STREQUAL "AARCH64" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
     OR (capstone_enabled_architectures STREQUAL "RISCV" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")))
    set_property(SOURCE cs.c APPEND PROPERTY
        COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_SPLIT_ALIAS_TEXT>")
endif()

if(capstone_enabled_architectures STREQUAL "WASM")
    add_compile_definitions(CAPSTONE_WASM_LITERAL_MNEMONICS CAPSTONE_WASM_DEDICATED_DECODER)
endif()

if(capstone_enabled_architectures STREQUAL "SPARC")
    add_compile_definitions(CAPSTONE_SPARC_SHORT_STATE_REGISTER_NAMES)
endif()

if(capstone_enabled_architectures STREQUAL "AARCH64")
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set_property(SOURCE arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_AARCH64_PACKED_CONDITION_NAMES>")
    endif()
    add_compile_definitions(CAPSTONE_AARCH64_SHORT_REGISTER_NAMES CAPSTONE_AARCH64_INIT_CONSTRUCTED_OPERANDS CAPSTONE_AARCH64_DEDICATED_SCAN CAPSTONE_AARCH64_SKIP_UNUSED_OPERAND_DETAIL)
endif()

# Dedicated builds of these backends use their generated mnemonic tries.
set(alias_trie_architectures AARCH64 MIPS PPC SPARC)
set(use_alias_trie ON)
foreach(arch IN LISTS SUPPORTED_ARCHITECTURES)
    if(CAPSTONE_${arch}_SUPPORT AND NOT arch IN_LIST alias_trie_architectures)
        set(use_alias_trie OFF)
        break()
    endif()
endforeach()
if(use_alias_trie)
    add_compile_definitions(CAPSTONE_USE_ALIAS_TRIE)
endif()

option(CAPSTONE_MIPS_FINAL_OUTPUT_TRIM "Remove leading whitespace once at the MIPS output boundary" OFF)
option(CAPSTONE_MIPS_PRECHECK_PRINTED_ALIAS "Check the MIPS printer alias flag before calling the isolated mnemonic lookup" OFF)
option(CAPSTONE_X86_REDUCE "x86 with reduce instruction sets to minimize library" OFF)
option(CAPSTONE_X86_ATT_DISABLE "Disable x86 AT&T syntax" OFF)
option(CAPSTONE_X86_NEAR_INDIRECT_OUTPUT "Enable near CALL/JMP output in the static x86-64 iterator" OFF)
option(CAPSTONE_X86_WORD_TEMPLATES "Use generated Intel iterator records on 64-bit little-endian hosts" OFF)
option(CAPSTONE_MIXED_NATIVE_OPERANDS "Initialize constructed operands in the eight-backend static reader" OFF)
if(CAPSTONE_MIXED_NATIVE_OPERANDS AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
   AND capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;SPARC;X86;RISCV;XTENSA"
   AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_OSXKERNEL_SUPPORT
   AND NOT CAPSTONE_USE_ARCH_REGISTRATION AND CMAKE_SIZEOF_VOID_P EQUAL 8
   AND CMAKE_C_COMPILER_ID MATCHES "Clang")
    set_property(SOURCE cs.c MCInstStorage.c SStream.c arch/ARM/ARMMapping.c
        arch/AArch64/AArch64Mapping.c arch/PowerPC/PPCMapping.c
        arch/RISCV/RISCVDisassembler.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_MIXED_NATIVE_OPERANDS)
    set_property(SOURCE arch/ARM/ARMDisassembler.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_ARM_THUMB_WIDTH)
    # Use the dedicated ARM printer's guarded paths in the mixed reader too.
    set_property(SOURCE arch/ARM/ARMMapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_ARM_COPY_OPERAND_DEFAULTS CAPSTONE_SKIP_EMPTY_TIES CAPSTONE_ARM_INLINE_SLOT)
    set_property(SOURCE arch/PowerPC/PPCMapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_PPC_INLINE_SLOT CAPSTONE_PPC_INLINE_ALIAS_DETAILS)
    set_property(SOURCE arch/ARM/ARMInstPrinter.c arch/ARM/ARMMapping.c
        arch/AArch64/AArch64InstPrinter.c arch/AArch64/AArch64Mapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_ARM_INLINE_ALIAS_DETAILS)
    set_property(SOURCE arch/ARM/ARMInstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_ARM_FORMAT_MARKUP CAPSTONE_ARM_IMM12_SUFFIX CAPSTONE_ARM_NATIVE_FORMAT)
    set_property(SOURCE arch/ARM/ARMInstPrinter.c arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_INLINE_PRINTER_MARKUP)
    set_property(SOURCE arch/PowerPC/PPCInstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_PPC_MIXED_PRINT)
    # Rule out prefix and extension decoders using their generated major opcodes.
    set_property(SOURCE arch/PowerPC/PPCDisassembler.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_PPC_PRIMARY_DISPATCH)
    # The initializer already clears the entire AArch64 detail record.
    set_property(SOURCE arch/AArch64/AArch64Mapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS AARCH64_PRECLEARED_OPERANDS CAPSTONE_SKIP_EMPTY_TIES CAPSTONE_AARCH64_INLINE_SLOT)
    set_property(SOURCE arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_AARCH64_SHORT_REGISTER_NAMES CAPSTONE_AARCH64_SKIP_UNUSED_OPERAND_DETAIL
            CAPSTONE_AARCH64_FORMAT_MARKUP)
    set_property(SOURCE arch/RISCV/RISCVMapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_RISCV_REUSE_OPERAND_ROW CAPSTONE_RISCV_SHORT_IMPLICIT_LISTS
        CAPSTONE_RISCV_INLINE_SLOT CAPSTONE_RISCV_GROUP_PREFIX)
    set_property(SOURCE arch/RISCV/RISCVInstPrinter.c arch/RISCV/RISCVMapping.c APPEND PROPERTY
        COMPILE_DEFINITIONS CAPSTONE_RISCV_INLINE_OPERAND_DETAILS)
    set(capstone_mixed_native ON)
    # Reuse the checked compressed expansion, alias and GPR paths without
    # enabling the single-backend decoder assumptions.
    set_property(SOURCE arch/RISCV/RISCVInstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_INLINE_EXPANSION_COPY;RISCV_INLINE_REGISTER_CLASSES;RISCV_SHORT_GPR_NAMES;RISCV_MIXED_ALIAS_PRINT>")
    set(capstone_storage_source MCInstStorage.c)
endif()
option(CAPSTONE_X86_SCAN_ADAPTER "Build the private x86 scan adapter hook" OFF)
option(CAPSTONE_OSXKERNEL_SUPPORT "Support to embed Capstone into OS X Kernel extensions" OFF)

if(CAPSTONE_X86_SCAN_ADAPTER)
    if(NOT CAPSTONE_X86_SUPPORT OR CAPSTONE_X86_REDUCE)
        message(FATAL_ERROR "The private scan adapter requires the full x86 decoder")
    endif()
    add_definitions(-DCAPSTONE_X86_SCAN_ADAPTER)
endif()

if(CAPSTONE_BUILD_DIET)
    add_definitions(-DCAPSTONE_DIET)
endif()

if(CAPSTONE_USE_DEFAULT_ALLOC)
    add_definitions(-DCAPSTONE_USE_SYS_DYN_MEM)
endif()

if(CAPSTONE_USE_ARCH_REGISTRATION)
    add_definitions(-DCAPSTONE_USE_ARCH_REGISTRATION)
elseif(CAPSTONE_ARCHITECTURE_DEFAULT)
    # propagate architecture support variables to preprocessor
    foreach(supported_architecture ${SUPPORTED_ARCHITECTURES})
        set(option_name "CAPSTONE_${supported_architecture}_SUPPORT")
        if(${option_name})
            message("Enabling ${option_name}")
            add_definitions("-D${option_name}")
        endif()
    endforeach()
endif()

if(CAPSTONE_X86_REDUCE)
    add_definitions(-DCAPSTONE_X86_REDUCE)
endif()

if(CAPSTONE_X86_ATT_DISABLE)
    add_definitions(-DCAPSTONE_X86_ATT_DISABLE)
endif()

if(CAPSTONE_DEBUG OR CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_definitions(-DCAPSTONE_DEBUG)
endif()

# Force static runtime libraries
if(CAPSTONE_BUILD_STATIC_MSVC_RUNTIME)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# The directory for external project patches.
set(EXTERNAL_PROJ_PATCH_DIR ${PROJECT_SOURCE_DIR}/ext_patches/)

## sources
set(SOURCES_ENGINE
    cs.c
    Mapping.c
    AliasMapping.c
    AliasPatternLookup.c
    MCInst.c
    MCInstrDesc.c
    MCInstPrinter.c
    MCRegisterInfo.c
    SStream.c
    utils.c
)
set(HEADERS_ENGINE
    cs_disasm_internal.h
    cs_assert.h
    cs_simple_types.h
    cs_priv.h
    LEB128.h
    Mapping.h
    MathExtras.h
    MCDisassembler.h
    MCFixedLenDisassembler.h
    MCInst.h
    MCInstrDesc.h
    MCInstPrinter.h
    MCRegisterInfo.h
    SStream.h
    utils.h
)

set(HEADERS_COMMON
    include/capstone/aarch64.h
    include/capstone/arm64.h
    include/capstone/arm.h
    include/capstone/capstone.h
    include/capstone/cs_operand.h
    include/capstone/evm.h
    include/capstone/wasm.h
    include/capstone/mips.h
    include/capstone/ppc.h
    include/capstone/x86.h
    include/capstone/sparc.h
    include/capstone/systemz.h
    include/capstone/systemz_compatibility.h
    include/capstone/xcore.h
    include/capstone/m68k.h
    include/capstone/tms320c64x.h
    include/capstone/m680x.h
    include/capstone/mos65xx.h
    include/capstone/bpf.h
    include/capstone/riscv.h
    include/capstone/sh.h
    include/capstone/tricore.h
    include/capstone/platform.h
    include/capstone/sh.h
    include/capstone/alpha.h
    include/capstone/hppa.h
    include/capstone/loongarch.h
    include/capstone/xtensa.h
    include/capstone/arc.h
)

## architecture support
if(CAPSTONE_ARM_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_ARM)
    if(capstone_enabled_architectures STREQUAL "ARM" AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
       AND NOT CAPSTONE_BUILD_DIET AND CMAKE_SYSTEM_NAME STREQUAL "Linux"
       AND CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18
       AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19 AND CMAKE_SIZEOF_VOID_P EQUAL 8
       AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set_property(SOURCE arch/ARM/ARMDisassembler.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:ARM_MVE_SHARED_PREDICATES=1>")
    endif()
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_arm.c)
    set(SOURCES_ARM
        arch/ARM/ARMBaseInfo.c
        arch/ARM/ARMDisassembler.c
        arch/ARM/ARMDisassemblerExtension.c
        arch/ARM/ARMInstPrinter.c
        arch/ARM/ARMMapping.c
        arch/ARM/ARMModule.c
    )
    set(HEADERS_ARM
        arch/ARM/ARMAddressingModes.h
        arch/ARM/ARMBaseInfo.h
        arch/ARM/ARMDisassemblerExtension.h
        arch/ARM/ARMInstPrinter.h
        arch/ARM/ARMLinkage.h
        arch/ARM/ARMMapping.h
        arch/ARM/ARMGenAsmWriter.inc
        arch/ARM/ARMGenDisassemblerTables.inc
        arch/ARM/ARMGenInstrInfo.inc
        arch/ARM/ARMGenRegisterInfo.inc
        arch/ARM/ARMGenSubtargetInfo.inc
        arch/ARM/ARMGenCSFeatureName.inc
        arch/ARM/ARMGenCSMappingInsn.inc
        arch/ARM/ARMGenCSMappingInsnOp.inc
        arch/ARM/ARMGenCSMappingInsnOpDiet.inc
        arch/ARM/ARMGenCSMappingInsnOpRows.inc
        arch/ARM/ARMGenCSMappingInsnName.inc
        arch/ARM/ARMGenSystemRegister.inc
    )
endif()

if(CAPSTONE_AARCH64_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_AARCH64)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_aarch64.c)
    set(SOURCES_AARCH64
        arch/AArch64/AArch64BaseInfo.c
        arch/AArch64/AArch64Disassembler.c
        arch/AArch64/AArch64DisassemblerExtension.c
        arch/AArch64/AArch64InstPrinter.c
        arch/AArch64/AArch64Mapping.c
        arch/AArch64/AArch64Module.c
    )
    set(HEADERS_AARCH64
        arch/AArch64/AArch64AddressingModes.h
        arch/AArch64/AArch64BaseInfo.h
        arch/AArch64/AArch64DisassemblerExtension.h
        arch/AArch64/AArch64InstPrinter.h
        arch/AArch64/AArch64Linkage.h
        arch/AArch64/AArch64Mapping.h
        arch/AArch64/AArch64GenAsmWriter.inc
        arch/AArch64/AArch64GenDisassemblerTables.inc
        arch/AArch64/AArch64GenInstrInfo.inc
        arch/AArch64/AArch64GenRegisterInfo.inc
        arch/AArch64/AArch64GenSubtargetInfo.inc
        arch/AArch64/AArch64GenSystemOperands.inc
        arch/AArch64/AArch64GenCSMappingInsn.inc
        arch/AArch64/AArch64GenCSMappingInsnName.inc
        arch/AArch64/AArch64GenCSMappingInsnOp.inc
        arch/AArch64/AArch64GenCSMappingInsnOpDiet.inc
        arch/AArch64/AArch64GenCSMappingInsnOpRows.inc
    )
endif()

if(CAPSTONE_MIPS_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_MIPS)
    if(CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND CAPSTONE_X86_SUPPORT AND CAPSTONE_RISCV_SUPPORT AND CMAKE_SYSTEM_NAME STREQUAL "Linux"
       AND CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18
       AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19 AND CMAKE_SIZEOF_VOID_P EQUAL 8
       AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
        set_property(SOURCE arch/Mips/MipsMapping.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_MIPS_LOCAL_DETAIL_SLOT>")
    endif()
    if(CAPSTONE_MIPS_FINAL_OUTPUT_TRIM)
        set_property(SOURCE arch/Mips/MipsInstPrinter.c APPEND PROPERTY
            COMPILE_DEFINITIONS CAPSTONE_MIPS_FINAL_OUTPUT_TRIM)
    endif()
    if(CAPSTONE_MIPS_PRECHECK_PRINTED_ALIAS)
        set_property(SOURCE arch/Mips/MipsMapping.c APPEND PROPERTY
            COMPILE_DEFINITIONS CAPSTONE_MIPS_PRECHECK_PRINTED_ALIAS)
    endif()
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_mips.c)
    set(SOURCES_MIPS
        arch/Mips/MipsAliasMatch.c
        arch/Mips/MipsDisassembler.c
        arch/Mips/MipsInstPrinter.c
        arch/Mips/MipsMapping.c
        arch/Mips/MipsModule.c
    )
    set(HEADERS_MIPS
        arch/Mips/MipsDisassembler.h
        arch/Mips/MipsGenAsmWriter.inc
        arch/Mips/MipsGenDisassemblerTables.inc
        arch/Mips/MipsGenInstrInfo.inc
        arch/Mips/MipsGenRegisterInfo.inc
        arch/Mips/MipsGenSubtargetInfo.inc
        arch/Mips/MipsInstPrinter.h
        arch/Mips/MipsMapping.h
        arch/Mips/MipsMappingInsn.inc
    )
    set(HEADERS_MIPS
        arch/Mips/MipsDisassembler.h
        arch/Mips/MipsGenAsmWriter.inc
        arch/Mips/MipsGenDisassemblerTables.inc
        arch/Mips/MipsGenInstrInfo.inc
        arch/Mips/MipsGenRegisterInfo.inc
        arch/Mips/MipsGenSubtargetInfo.inc
        arch/Mips/MipsInstPrinter.h
        arch/Mips/MipsMapping.h
        arch/Mips/MipsGenCSMappingInsnOpRows.inc
    )
endif()

if(CAPSTONE_PPC_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_POWERPC)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_powerpc.c)
    set(SOURCES_PPC
        arch/PowerPC/PPCDisassembler.c
        arch/PowerPC/PPCInstPrinter.c
        arch/PowerPC/PPCMapping.c
        arch/PowerPC/PPCModule.c
    )
    set(HEADERS_PPC
        arch/PowerPC/PPCInstrInfo.h
        arch/PowerPC/PPCLinkage.h
        arch/PowerPC/PPCMapping.h
        arch/PowerPC/PPCMCTargetDesc.h
        arch/PowerPC/PPCPredicates.h
        arch/PowerPC/PPCRegisterInfo.h
        arch/PowerPC/PPCGenAsmWriter.inc
        arch/PowerPC/PPCGenCSFeatureName.inc
        arch/PowerPC/PPCGenCSMappingInsn.inc
        arch/PowerPC/PPCGenCSMappingInsnOp.inc
        arch/PowerPC/PPCGenCSMappingInsnOpDiet.inc
        arch/PowerPC/PPCGenCSMappingInsnOpRows.inc
        arch/PowerPC/PPCGenCSMappingInsnName.inc
        arch/PowerPC/PPCGenCSOpGroup.inc
        arch/PowerPC/PPCGenDisassemblerTables.inc
        arch/PowerPC/PPCGenInstrInfo.inc
        arch/PowerPC/PPCGenSubtargetInfo.inc
        arch/PowerPC/PPCGenRegisterInfo.inc
    )
endif()

if(CAPSTONE_X86_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_X86)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_x86.c)
    # Only mixed ELF shared-library builds use the scalar post-printer.
    if(CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND NOT CAPSTONE_X86_REDUCE AND NOT capstone_enabled_architectures STREQUAL "X86"
       AND CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF" AND CMAKE_C_COMPILER_ID MATCHES "^(Clang|GNU)$")
        set(capstone_x86_postprinter arch/X86/X86PostPrinter.c)
        set_property(SOURCE arch/X86/X86Mapping.c ${capstone_x86_postprinter} APPEND
                     PROPERTY COMPILE_DEFINITIONS CAPSTONE_X86_SHARED_POSTPRINTER)
        if(NOT CAPSTONE_BUILD_STATIC_LIBS AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_X86_ATT_DISABLE
           AND capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV"
           AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
           AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
           AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
            set_property(SOURCE ${capstone_x86_postprinter} APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_VEX_PLAIN_DETAIL>")
        endif()
    endif()
    set(SOURCES_X86
        arch/X86/X86Disassembler.c
        arch/X86/X86DisassemblerDecoder.c
        arch/X86/X86IntelInstPrinter.c
        arch/X86/X86IntelInstPrinterPrechecked.c
        arch/X86/X86InstPrinterCommon.c
        arch/X86/X86Mapping.c
        ${capstone_x86_postprinter}
        arch/X86/X86Module.c
        arch/X86/X86ImmediateOutput.c
        arch/X86/X86MemoryOutput.c
        arch/X86/X86OutputIterator.c
        arch/X86/X86VectorOutput.c
        arch/X86/X86EvexScan.c
        arch/X86/X86EvexMemoryOutput.c
    )
    # Use scalar/vector stores or libc for the fixed public output buffers.
    # Generic x64 GCC otherwise emits REP STOS even for the short clears.
    if((capstone_enabled_architectures STREQUAL "X86" OR capstone_enabled_architectures STREQUAL "MIPS;X86"
        OR capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;X86")
       AND CMAKE_C_COMPILER_ID STREQUAL "GNU"
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SIZEOF_VOID_P EQUAL 8
       AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set_property(SOURCE arch/X86/X86ImmediateOutput.c arch/X86/X86MemoryOutput.c arch/X86/X86OutputIterator.c arch/X86/X86VectorOutput.c arch/X86/X86EvexMemoryOutput.c
            APPEND PROPERTY COMPILE_OPTIONS "$<$<CONFIG:Release>:-mstringop-strategy=libcall>")
    endif()
    # MSVC can inline the decoder into the public iterator under LTCG, giving
    # even a compact scan a very large probed stack frame.
    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC" AND MSVC_C_ARCHITECTURE_ID STREQUAL "x64")
        if(CAPSTONE_BUILD_STATIC_MSVC_RUNTIME)
            set_property(SOURCE arch/X86/X86DisassemblerDecoder.c APPEND PROPERTY COMPILE_OPTIONS /GL-)
        elseif(capstone_enabled_architectures STREQUAL "X86")
            set(x86_release_ipo ${CMAKE_INTERPROCEDURAL_OPTIMIZATION})
            if(DEFINED CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE)
                set(x86_release_ipo ${CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE})
            endif()
            if(x86_release_ipo)
                set_property(SOURCE arch/X86/X86DisassemblerDecoder.c APPEND PROPERTY COMPILE_OPTIONS "$<$<CONFIG:Release>:/GL->")
                set_property(SOURCE arch/X86/X86Disassembler.c APPEND PROPERTY COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_X86_LTCG_WRITEMASK>")
            endif()
        endif()
    endif()
    set(SOURCES_X86_NUMBERS arch/X86/X86IntelInstPrinterNumbers.c)
    set(HEADERS_X86
        arch/X86/X86BaseInfo.h
        arch/X86/X86Disassembler.h
        arch/X86/X86DisassemblerDecoder.h
        arch/X86/X86DisassemblerDecoderCommon.h
        arch/X86/X86FeatureExtension.h
        arch/X86/X86GenAsmWriter.inc
        arch/X86/X86GenAsmWriter1.inc
        arch/X86/X86GenAsmWriter1_reduce.inc
        arch/X86/X86GenAsmWriter_reduce.inc
        arch/X86/X86GenDisassemblerTables.inc
        arch/X86/X86GenDisassemblerTables_reduce.inc
        arch/X86/X86GenInstrInfo.inc
        arch/X86/X86GenInstrInfo_reduce.inc
        arch/X86/X86GenRegisterInfo.inc
        arch/X86/X86InstPrinter.h
        arch/X86/X86Mapping.h
        arch/X86/X86MappingInsn.inc
        arch/X86/X86MappingInsnOp.inc
        arch/X86/X86MappingInsnOp_reduce.inc
        arch/X86/X86MappingInsn_reduce.inc
    )
    set(HEADERS_X86
        arch/X86/X86BaseInfo.h
        arch/X86/X86Disassembler.h
        arch/X86/X86DisassemblerDecoder.h
        arch/X86/X86DisassemblerDecoderCommon.h
        arch/X86/X86FeatureExtension.h
        arch/X86/X86GenAsmWriter.inc
        arch/X86/X86GenAsmWriter1.inc
        arch/X86/X86GenAsmWriter1_reduce.inc
        arch/X86/X86GenAsmWriter_reduce.inc
        arch/X86/X86GenDisassemblerTables.inc
        arch/X86/X86GenDisassemblerTables_reduce.inc
        arch/X86/X86GenInstrInfo.inc
        arch/X86/X86GenInstrInfo_reduce.inc
        arch/X86/X86GenRegisterInfo.inc
        arch/X86/X86InstPrinter.h
        arch/X86/X86Mapping.h
    )
    if(CAPSTONE_X86_WORD_TEMPLATES AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
       AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_X86_REDUCE
       AND NOT CAPSTONE_X86_SCAN_ADAPTER AND NOT CAPSTONE_OSXKERNEL_SUPPORT
       AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN"
       AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        set(capstone_link_word_readers ON)
        add_compile_definitions(CS_X86_WORD_TEMPLATES)
        if(capstone_mixed_native)
            list(APPEND SOURCES_X86 arch/X86/X86PublicScan.c)
            set_property(SOURCE arch/X86/X86WordDecoder.c arch/X86/X86PublicScan.c
                arch/X86/X86Mapping.c arch/X86/X86VectorFallback64.c APPEND PROPERTY
                COMPILE_DEFINITIONS CS_X86_WORD_EVEX)
            set_property(SOURCE arch/X86/X86PlainEvexOutput.c APPEND PROPERTY
                COMPILE_DEFINITIONS X86_VECTOR_TOKENS_ONLY)
        endif()
        if(capstone_mixed_native AND NOT CAPSTONE_X86_ATT_DISABLE AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15)
            set_property(SOURCE arch/X86/X86WordDecoder.c APPEND PROPERTY
                COMPILE_DEFINITIONS CS_X86_WORD_LEGACY16)
        endif()
        list(APPEND SOURCES_X86 arch/X86/X86WordDecoder.c)
        list(APPEND HEADERS_X86 WordTemplate.h WordTemplateOutput.h
            arch/X86/X86WordDecode.h arch/X86/X86WordFields.h arch/X86/X86WordTemplate.h
            arch/X86/X86GenWordTemplates32.inc arch/X86/X86GenWordTemplates64.inc
            arch/X86/X86GenWordScan.inc)
    endif()
    if(NOT CAPSTONE_BUILD_DIET)
        set(SOURCES_X86 ${SOURCES_X86} arch/X86/X86ATTInstPrinter.c)
    endif()
endif()

if(CAPSTONE_SPARC_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_SPARC)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_sparc.c)
    set(SOURCES_SPARC
        arch/Sparc/SparcDisassembler.c
        arch/Sparc/SparcDisassemblerExtension.c
        arch/Sparc/SparcInstPrinter.c
        arch/Sparc/SparcMapping.c
        arch/Sparc/SparcModule.c
    )
    set(HEADERS_SPARC
        arch/Sparc/SparcDisassemblerExtension.h
        arch/Sparc/SparcInstPrinter.h
        arch/Sparc/SparcLinkage.h
        arch/Sparc/SparcMCTargetDesc.h
        arch/Sparc/SparcMapping.h
        arch/Sparc/SparcModule.h
        arch/Sparc/SparcGenAsmWriter.inc
        arch/Sparc/SparcGenCSAliasMnemMap.inc
        arch/Sparc/SparcGenCSFeatureName.inc
        arch/Sparc/SparcGenCSMappingInsn.inc
        arch/Sparc/SparcGenCSMappingInsnName.inc
        arch/Sparc/SparcGenCSMappingInsnOp.inc
        arch/Sparc/SparcGenCSMappingInsnOpDiet.inc
        arch/Sparc/SparcGenCSOpGroup.inc
        arch/Sparc/SparcGenDisassemblerTables.inc
        arch/Sparc/SparcGenInstrInfo.inc
        arch/Sparc/SparcGenRegisterInfo.inc
        arch/Sparc/SparcGenSubtargetInfo.inc
        arch/Sparc/SparcGenSystemOperands.inc
    )
endif()

if(CAPSTONE_SYSTEMZ_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_SYSTEMZ)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_systemz.c)
    set(SOURCES_SYSTEMZ
        arch/SystemZ/SystemZDisassembler.c
        arch/SystemZ/SystemZDisassemblerExtension.c
        arch/SystemZ/SystemZInstPrinter.c
        arch/SystemZ/SystemZMapping.c
        arch/SystemZ/SystemZModule.c
        arch/SystemZ/SystemZMCTargetDesc.c
    )
    set(HEADERS_SYSTEMZ
        arch/SystemZ/SystemZLinkage.h
        arch/SystemZ/SystemZDisassemblerExtension.h
        arch/SystemZ/SystemZInstPrinter.h
        arch/SystemZ/SystemZMCTargetDesc.h
        arch/SystemZ/SystemZMapping.h
        arch/SystemZ/SystemZModule.h
        arch/SystemZ/SystemZGenAsmWriter.inc
        arch/SystemZ/SystemZGenCSAliasMnemMap.inc
        arch/SystemZ/SystemZGenCSFeatureName.inc
        arch/SystemZ/SystemZGenCSMappingInsn.inc
        arch/SystemZ/SystemZGenCSMappingInsnName.inc
        arch/SystemZ/SystemZGenCSMappingInsnOp.inc
        arch/SystemZ/SystemZGenCSOpGroup.inc
        arch/SystemZ/SystemZGenDisassemblerTables.inc
        arch/SystemZ/SystemZGenInstrInfo.inc
        arch/SystemZ/SystemZGenRegisterInfo.inc
        arch/SystemZ/SystemZGenSubtargetInfo.inc
    )
endif()

if(CAPSTONE_XCORE_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_XCORE)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_xcore.c)
    set(SOURCES_XCORE
        arch/XCore/XCoreDisassembler.c
        arch/XCore/XCoreInstPrinter.c
        arch/XCore/XCoreMapping.c
        arch/XCore/XCoreModule.c
    )
    set(HEADERS_XCORE
        arch/XCore/XCoreDisassembler.h
        arch/XCore/XCoreGenAsmWriter.inc
        arch/XCore/XCoreGenDisassemblerTables.inc
        arch/XCore/XCoreGenInstrInfo.inc
        arch/XCore/XCoreGenRegisterInfo.inc
        arch/XCore/XCoreInstPrinter.h
        arch/XCore/XCoreMapping.h
        arch/XCore/XCoreMappingInsn.inc
    )
endif()

if(CAPSTONE_M68K_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_M68K)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_m68k.c)
    set(SOURCES_M68K
        arch/M68K/M68KDisassembler.c
        arch/M68K/M68KInstPrinter.c
        arch/M68K/M68KModule.c
    )
    set(HEADERS_M68K
        arch/M68K/M68KDisassembler.h
    )
endif()

if(CAPSTONE_TMS320C64X_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_TMS320C64X)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_tms320c64x.c)
    set(SOURCES_TMS320C64X
        arch/TMS320C64x/TMS320C64xDisassembler.c
        arch/TMS320C64x/TMS320C64xInstPrinter.c
        arch/TMS320C64x/TMS320C64xMapping.c
        arch/TMS320C64x/TMS320C64xModule.c
    )
    set(HEADERS_TMS320C64X
        arch/TMS320C64x/TMS320C64xDisassembler.h
        arch/TMS320C64x/TMS320C64xGenAsmWriter.inc
        arch/TMS320C64x/TMS320C64xGenDisassemblerTables.inc
        arch/TMS320C64x/TMS320C64xGenInstrInfo.inc
        arch/TMS320C64x/TMS320C64xGenRegisterInfo.inc
        arch/TMS320C64x/TMS320C64xInstPrinter.h
        arch/TMS320C64x/TMS320C64xMapping.h
    )
endif()

if(CAPSTONE_M680X_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_M680X)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_m680x.c)
    set(SOURCES_M680X
        arch/M680X/M680XDisassembler.c
        arch/M680X/M680XInstPrinter.c
        arch/M680X/M680XModule.c
    )
    set(HEADERS_M680X
        arch/M680X/M680XInstPrinter.h
        arch/M680X/M680XDisassembler.h
        arch/M680X/M680XDisassemblerInternals.h
    )
endif()

if(CAPSTONE_EVM_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_EVM)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_evm.c)
    set(SOURCES_EVM
        arch/EVM/EVMDisassembler.c
        arch/EVM/EVMInstPrinter.c
        arch/EVM/EVMMapping.c
        arch/EVM/EVMModule.c
    )
    set(HEADERS_EVM
        arch/EVM/EVMDisassembler.h
        arch/EVM/EVMInstPrinter.h
        arch/EVM/EVMMapping.h
        arch/EVM/EVMMappingInsn.inc
    )
endif()

if(CAPSTONE_WASM_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_WASM)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_wasm.c)
    set(SOURCES_WASM
        arch/WASM/WASMDisassembler.c
        arch/WASM/WASMInstPrinter.c
        arch/WASM/WASMMapping.c
        arch/WASM/WASMModule.c
    )
    set(HEADERS_WASM
        arch/WASM/WASMDisassembler.h
        arch/WASM/WASMInstPrinter.h
        arch/WASM/WASMMapping.h
    )
endif()

if(CAPSTONE_MOS65XX_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_MOS65XX)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_mos65xx.c)
    set(SOURCES_MOS65XX
            arch/MOS65XX/MOS65XXModule.c
            arch/MOS65XX/MOS65XXDisassembler.c)
    set(HEADERS_SOURCES_MOS65XX
            arch/MOS65XX/MOS65XXDisassembler.h
    )
endif()

if(CAPSTONE_BPF_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_BPF)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_bpf.c)
    set(SOURCES_BPF
        arch/BPF/BPFDisassembler.c
        arch/BPF/BPFInstPrinter.c
        arch/BPF/BPFMapping.c
        arch/BPF/BPFModule.c
    )
    set(HEADERS_BPF
        arch/BPF/BPFConstants.h
        arch/BPF/BPFDisassembler.h
        arch/BPF/BPFInstPrinter.h
        arch/BPF/BPFMapping.h
        arch/BPF/BPFModule.h
    )
endif()

if(CAPSTONE_RISCV_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_RISCV)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_riscv.c)
    set(SOURCES_RISCV
        arch/RISCV/RISCVBaseInfo.c
        arch/RISCV/RISCVDisassembler.c
        arch/RISCV/RISCVDisassemblerExtension.c
        arch/RISCV/RISCVInstPrinter.c
        arch/RISCV/RISCVMapping.c
        arch/RISCV/RISCVModule.c
    )
    set(HEADERS_RISCV
        arch/RISCV/RISCVBaseInfo.h
        arch/RISCV/RISCVDisassemblerExtension.h
        arch/RISCV/RISCVInstPrinter.h
        arch/RISCV/RISCVMapping.h
        arch/RISCV/RISCVModule.h
        arch/RISCV/RISCVLinkage.h
        arch/RISCV/RISCVGenAsmWriter.inc
        arch/RISCV/RISCVGenCSAliasMnemMap.inc
        arch/RISCV/RISCVGenCSFeatureName.inc
        arch/RISCV/RISCVGenCSMappingInsn.inc
        arch/RISCV/RISCVGenCSMappingInsnName.inc
        arch/RISCV/RISCVGenCSMappingInsnOp.inc
        arch/RISCV/RISCVGenCSMappingInsnOpDiet.inc
        arch/RISCV/RISCVGenCSMappingInsnOpRows.inc
        arch/RISCV/RISCVGenCSOpGroup.inc
        arch/RISCV/RISCVGenCSSystemOperandsEnum.inc
        arch/RISCV/RISCVGenDisassemblerTables.inc
        arch/RISCV/RISCVGenInstrInfo.inc
        arch/RISCV/RISCVGenRegisterInfo.inc
        arch/RISCV/RISCVGenSubtargetInfo.inc
        arch/RISCV/RISCVGenSystemOperands.inc
        arch/RISCV/RISCVGenCompressedInstructionsInfo.inc
        arch/RISCV/RISCVGenCSAliasEnum.inc
        arch/RISCV/RISCVGenCSFeatureEnum.inc
        arch/RISCV/RISCVGenCSInsnEnum.inc
        arch/RISCV/RISCVGenCSRegEnum.inc
    )
endif()

if(CAPSTONE_SH_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_SH)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_sh.c)
    set(SOURCES_SH
        arch/SH/SHDisassembler.c
        arch/SH/SHInstPrinter.c
        arch/SH/SHModule.c
    )
    set(HEADERS_SH
        arch/SH/SHDisassembler.h
        arch/SH/SHInstPrinter.h
        arch/SH/SHModule.h
        arch/SH/SHInsnTable.inc
    )
endif()

if (CAPSTONE_TRICORE_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_TRICORE)
    if(capstone_enabled_architectures STREQUAL "TRICORE")
        set_property(SOURCE arch/TriCore/TriCoreDisassembler.c APPEND PROPERTY COMPILE_DEFINITIONS CAPSTONE_TRICORE_DIRECT_DECODER)
    endif()
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_tricore.c)
    set(SOURCES_TRICORE
            arch/TriCore/TriCoreDisassembler.c
            arch/TriCore/TriCoreInstPrinter.c
            arch/TriCore/TriCoreMapping.c
            arch/TriCore/TriCoreModule.c
            )
    set(HEADERS_TRICORE
            arch/TriCore/TriCoreDisassembler.h
            arch/TriCore/TriCoreLinkage.h
            arch/TriCore/TriCoreGenAsmWriter.inc
            arch/TriCore/TriCoreGenDisassemblerTables.inc
            arch/TriCore/TriCoreGenInstrInfo.inc
            arch/TriCore/TriCoreGenRegisterInfo.inc
            arch/TriCore/TriCoreMapping.h
            arch/TriCore/TriCoreModule.h
            )
endif ()

if (CAPSTONE_ALPHA_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_ALPHA)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_alpha.c)
    set(SOURCES_ALPHA
            arch/Alpha/AlphaDisassembler.c
            arch/Alpha/AlphaInstPrinter.c
            arch/Alpha/AlphaMapping.c
            arch/Alpha/AlphaModule.c
            )
    set(HEADERS_ALPHA
            arch/Alpha/AlphaDisassembler.h
            arch/Alpha/AlphaGenAsmWriter.inc
            arch/Alpha/AlphaGenDisassemblerTables.inc
            arch/Alpha/AlphaGenInstrInfo.inc
            arch/Alpha/AlphaGenRegisterInfo.inc
            arch/Alpha/AlphaLinkage.h
            arch/Alpha/AlphaMapping.h
            arch/Alpha/AlphaModule.h
            arch/Alpha/AlphaGenCSMappingInsnOp.inc
            arch/Alpha/AlphaGenCSMappingInsnOpDiet.inc
            arch/Alpha/AlphaGenCSMappingInsn.inc
            arch/Alpha/AlphaGenCSMappingInsnName.inc
            )
endif ()

if(CAPSTONE_HPPA_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_HPPA)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_hppa.c)
    set(SOURCES_HPPA
        arch/HPPA/HPPADisassembler.c
        arch/HPPA/HPPAInstPrinter.c
        arch/HPPA/HPPAMapping.c
        arch/HPPA/HPPAModule.c
    )
    set(HEADERS_HPPA
        arch/HPPA/HPPAConstants.h
        arch/HPPA/HPPADisassembler.h
        arch/HPPA/HPPAInstPrinter.h
        arch/HPPA/HPPAMapping.h
        arch/HPPA/HPPAModule.h
    )
endif()

if (CAPSTONE_LOONGARCH_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_LOONGARCH)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_loongarch.c)
    set(SOURCES_LOONGARCH
            arch/LoongArch/LoongArchDisassembler.c
            arch/LoongArch/LoongArchDisassemblerExtension.c
            arch/LoongArch/LoongArchInstPrinter.c
            arch/LoongArch/LoongArchMapping.c
            arch/LoongArch/LoongArchModule.c
            )
    set(HEADERS_LOONGARCH
            arch/LoongArch/LoongArchInstPrinter.h
            arch/LoongArch/LoongArchMapping.h
            arch/LoongArch/LoongArchModule.h
            arch/LoongArch/LoongArchLinkage.h
            )
endif ()

if(CAPSTONE_XTENSA_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_XTENSA)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_xtensa.c)
    set(SOURCES_XTENSA
        arch/Xtensa/XtensaDisassembler.c
        arch/Xtensa/XtensaInstPrinter.c
        arch/Xtensa/XtensaMapping.c
        arch/Xtensa/XtensaModule.c
    )
    set(HEADERS_XTENSA
        arch/Xtensa/XtensaDisassembler.h
        arch/Xtensa/XtensaInstPrinter.h
        arch/Xtensa/XtensaMapping.h
        arch/Xtensa/XtensaModule.h
    )
endif()

if (CAPSTONE_ARC_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_ARC)
    set(CSTOOL_SRC
        ${CSTOOL_SRC}
        cstool/cstool_arc.c)
    set(SOURCES_ARC
            arch/ARC/ARCDisassembler.c
            arch/ARC/ARCInstPrinter.c
            arch/ARC/ARCMapping.c
            arch/ARC/ARCModule.c
            )
    set(HEADERS_ARC
            arch/ARC/ARCInstPrinter.h
            arch/ARC/ARCMapping.h
            arch/ARC/ARCModule.h
            arch/ARC/ARCLinkage.h
            )
endif ()

if (CAPSTONE_OSXKERNEL_SUPPORT)
    add_definitions(-DCAPSTONE_HAS_OSXKERNEL)
endif()

set(ALL_SOURCES
    ${SOURCES_ENGINE}
    ${SOURCES_ARM}
    ${SOURCES_AARCH64}
    ${SOURCES_MIPS}
    ${SOURCES_PPC}
    ${SOURCES_X86}
    ${SOURCES_SPARC}
    ${SOURCES_SYSTEMZ}
    ${SOURCES_XCORE}
    ${SOURCES_M68K}
    ${SOURCES_TMS320C64X}
    ${SOURCES_M680X}
    ${SOURCES_EVM}
    ${SOURCES_WASM}
    ${SOURCES_MOS65XX}
    ${SOURCES_BPF}
    ${SOURCES_RISCV}
    ${SOURCES_SH}
    ${SOURCES_TRICORE}
    ${SOURCES_ALPHA}
    ${SOURCES_HPPA}
    ${SOURCES_LOONGARCH}
    ${SOURCES_XTENSA}
    ${SOURCES_ARC}
    # Keep the numeric helper outside the existing printer and backend layout.
    ${SOURCES_X86_NUMBERS}
)

set(ALL_HEADERS
    ${HEADERS_COMMON}
    ${HEADERS_ENGINE}
    ${HEADERS_ARM}
    ${HEADERS_AARCH64}
    ${HEADERS_MIPS}
    ${HEADERS_PPC}
    ${HEADERS_X86}
    ${HEADERS_SPARC}
    ${HEADERS_SYSTEMZ}
    ${HEADERS_XCORE}
    ${HEADERS_M68K}
    ${HEADERS_TMS320C64X}
    ${HEADERS_M680X}
    ${HEADERS_EVM}
    ${HEADERS_WASM}
    ${HEADERS_MOS65XX}
    ${HEADERS_BPF}
    ${HEADERS_RISCV}
    ${HEADERS_SH}
    ${HEADERS_TRICORE}
    ${HEADERS_ALPHA}
    ${HEADERS_HPPA}
    ${HEADERS_LOONGARCH}
    ${HEADERS_XTENSA}
    ${HEADERS_ARC}
)

## properties
# version info
set_property(GLOBAL PROPERTY VERSION ${PROJECT_VERSION})

## targets
add_library(capstone_build_settings INTERFACE)
# The compact x86 records improve 32-bit detail in the six-backend static build.
if(capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV"
   AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
   AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_X86_REDUCE
   AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
   AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18 AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
   AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|aarch64|arm64|ARM64)$")
    target_compile_definitions(capstone_build_settings INTERFACE
        "$<$<CONFIG:Release>:CAPSTONE_X86_COMPACT_SCALAR_ROWS>")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        set_property(SOURCE arch/PowerPC/PPCDisassembler.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:PPC_RETAIN_PREFIX_WORD;PPC_ALIGN_DIRECT_DECODER>")
    endif()
    if(NOT CAPSTONE_X86_ATT_DISABLE AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_OSXKERNEL_SUPPORT)
        set(capstone_att_register_source "$<$<CONFIG:Release>:arch/X86/X86ATTRegisterOutput.c>")
        set_property(SOURCE arch/X86/X86ATTInstPrinter.c arch/X86/X86ATTRegisterOutput.c
            APPEND PROPERTY COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_ATT_REGISTER_OUTPUT>")
    endif()
    # Use cached access IDs and bounded masked-operand copies in the x86-64 static reader.
    set_property(SOURCE arch/RISCV/RISCVInstPrinter.c APPEND PROPERTY
        COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_MIXED_ALIAS_PRINT>")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        set(capstone_vex3_memory_output ON)
        set(capstone_prefixed_uimm_source "$<$<CONFIG:Release>:SStreamPrefixedImmediate.c>")
        set_property(SOURCE SStreamPrefixedImmediate.c arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:AARCH64_COMBINED_UIMM>")
        set_property(SOURCE arch/X86/X86Vex3MemoryOutput.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_MIXED_SIB_TRANSFERS>")
        set_property(SOURCE arch/PowerPC/PPCInstPrinter.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_USE_DIRECT_INT32_OUTPUT;CAPSTONE_PPC_OUTLINE_INT32>")
        set_property(SOURCE arch/X86/X86VectorOutput.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_VECTOR_REGISTER_TOKENS>")
        # Two-register 0F output improves PE32 on the mixed Linux x86-64 build.
        set_property(SOURCE arch/X86/X86MemoryFallback32.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_I386_ESCAPED_GPR_OUTPUT>")
        set_property(SOURCE arch/X86/X86MemoryFallback32.c arch/X86/X86RegisterFallback32.c
            APPEND PROPERTY COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_I386_SHARED_IMMEDIATE>")
        set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_EARLY_INTEL_PRINTER>")
        set_property(SOURCE arch/PowerPC/PPCDisassembler.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_PPC_PRIMARY_DISPATCH>")
        set_property(SOURCE arch/X86/X86Mapping.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_CACHED_OPERAND_ACCESS>")
        set_property(SOURCE arch/X86/X86Disassembler.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_CHECK_EVEX_WRITEMASK>")
        set_property(SOURCE arch/X86/X86Vex32Output.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_I386_MODRM_PLANS>")
        set_property(SOURCE arch/X86/X86Sse64Output.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_MODRM_PLANS>")
        set_property(SOURCE arch/X86/X86MemoryOutput.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_SHORT_MEMORY_ENCODING_COPY>")
        set_property(SOURCE arch/X86/X86Sse64Output.c arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_PACKED_HEX>")
        set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_OUTLINE_PACKED_HEX>")
        # The i386 base-memory reader has already determined its SIB and displacement lengths.
        set_property(SOURCE arch/X86/X86Vex32Output.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_COPY_I386_MEMORY_FIELDS;X86_I386_PACKED_RELATIVE>")
        # The x86-64 batch scanner needs the instruction address only on fallback.
        set_property(SOURCE arch/X86/X86BatchScan.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_BATCH_FALLBACK_ADDRESS>")
        set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_FIXED_MASKED_SUFFIX>")
    else()
        set_property(SOURCE arch/X86/X86InstPrinterCommon.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_PREDICATE_ENTRY_SLOT>")
        # On AArch64 hosts, use the VEX3 base-memory writer in the vector fallback.
        set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_VEX3_BASE_MEMORY>")
    endif()
endif()
add_library(capstone OBJECT ${ALL_SOURCES} ${capstone_storage_source} ${capstone_arm_char_source} ${capstone_att_register_source} ${capstone_prefixed_uimm_source} ${ALL_HEADERS})
target_link_libraries(capstone PUBLIC capstone_build_settings)
set_property(TARGET capstone PROPERTY C_STANDARD 99)
target_include_directories(capstone_build_settings INTERFACE
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
)
set_property(TARGET capstone PROPERTY POSITION_INDEPENDENT_CODE ON)

# Mixed shared libraries can use the same fixed-width public record decoders
# as standalone x86. The public iterator still owns skipdata and cursor state.
if(CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_STATIC_LIBS
   AND capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV"
   AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_X86_REDUCE
   AND NOT CAPSTONE_X86_ATT_DISABLE AND NOT CAPSTONE_OSXKERNEL_SUPPORT
   AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_BUILD_TYPE STREQUAL "Release"
   AND CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18
   AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19 AND CMAKE_SIZEOF_VOID_P EQUAL 8
   AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    set(capstone_mixed_shared_readers ON)
    set(capstone_vex3_memory_output ON)
endif()

# The x86-only public iterator uses the fixed-mode readers in both library forms.
if(CAPSTONE_X86_SUPPORT AND (CAPSTONE_BUILD_STATIC_LIBS OR CAPSTONE_BUILD_CSTEST OR capstone_mixed_shared_readers OR capstone_enabled_architectures STREQUAL "X86"))
    add_library(capstone_x86_iter32 OBJECT arch/X86/X86Vex32Output.c)
    target_link_libraries(capstone_x86_iter32 PRIVATE capstone_build_settings)
    set_target_properties(capstone_x86_iter32 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
    add_library(capstone_x86_iter64 OBJECT arch/X86/X86Sse64Output.c)
    target_link_libraries(capstone_x86_iter64 PRIVATE capstone_build_settings)
    if(CAPSTONE_X86_NEAR_INDIRECT_OUTPUT)
        target_compile_definitions(capstone_x86_iter64 PRIVATE CAPSTONE_X86_NEAR_INDIRECT_OUTPUT)
    endif()
    set_target_properties(capstone_x86_iter64 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
    set(capstone_x86_memory32 arch/X86/X86MemoryFallback32.c)
    set(capstone_x86_scan arch/X86/X86BatchScan.c)
    if(capstone_mixed_shared_readers)
        set(capstone_x86_readers ${capstone_x86_memory32})
        if(NOT CAPSTONE_X86_SCAN_ADAPTER)
            list(APPEND capstone_x86_readers ${capstone_x86_scan})
            set_property(SOURCE ${capstone_x86_scan} arch/X86/X86DisassemblerDecoder.c
                APPEND PROPERTY COMPILE_DEFINITIONS X86_SHARED_PACKED_SCAN)
        endif()
    elseif(capstone_vex3_memory_output)
        # Keep the batch scanner before the variable-size operand formatter.
        set(capstone_x86_readers
            "$<$<CONFIG:Release>:${capstone_x86_scan}>"
            ${capstone_x86_memory32}
            "$<$<NOT:$<CONFIG:Release>>:${capstone_x86_scan}>")
    else()
        set(capstone_x86_readers ${capstone_x86_memory32} ${capstone_x86_scan})
    endif()
    add_library(capstone_x86_native OBJECT ${capstone_x86_readers} arch/X86/X86VectorFallback64.c arch/X86/X86VexRegisterImmediate.c arch/X86/X86PlainEvexOutput.c arch/X86/X86RegisterFallback32.c)
    if(capstone_vex3_memory_output)
        # The memory fallback forwards both VEX2 and VEX3 register encodings.
        set_property(SOURCE arch/X86/X86VexRegisterImmediate.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_VEX3_SIGN_MASK_RECORD>")
        set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_VEX3_MEMORY_RECORD>")
        target_sources(capstone_x86_native PRIVATE
            "$<$<CONFIG:Release>:arch/X86/X86Vex3MemoryOutput.c>")
    endif()
    target_link_libraries(capstone_x86_native PRIVATE capstone_build_settings)
    set_target_properties(capstone_x86_native PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
    if(capstone_enabled_architectures STREQUAL "X86" OR capstone_mixed_shared_readers OR
       (capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV"
        AND CMAKE_SYSTEM_NAME STREQUAL "Darwin" AND CMAKE_C_COMPILER_ID MATCHES "Clang"
        AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_SHARED_LIBS
        AND NOT CAPSTONE_BUILD_DIET AND NOT CAPSTONE_X86_REDUCE))
        if(capstone_enabled_architectures STREQUAL "X86")
            target_sources(capstone_x86_native PRIVATE arch/X86/X86PublicOutput.c)
        elseif(capstone_mixed_shared_readers)
            set_target_properties(capstone_x86_iter32 capstone_x86_iter64 capstone_x86_native
                PROPERTIES C_VISIBILITY_PRESET hidden)
            target_compile_definitions(capstone_build_settings INTERFACE CAPSTONE_SHARED_X86_READERS)
        else()
            target_compile_definitions(capstone_build_settings INTERFACE CAPSTONE_STATIC_X86_READERS)
        endif()
        set(capstone_link_output_readers ON)
    endif()
    # Template misses reuse the existing native Intel reader, also when a
    # consumer links the object target directly (e.g. fuzz_disasm).
    if(capstone_link_output_readers OR capstone_link_word_readers)
        set(capstone_x86_objects
            $<TARGET_OBJECTS:capstone_x86_iter32> $<TARGET_OBJECTS:capstone_x86_iter64>
            $<TARGET_OBJECTS:capstone_x86_native>)
        target_sources(capstone INTERFACE ${capstone_x86_objects})
    endif()
endif()

if(CAPSTONE_BUILD_STATIC_LIBS)
    set(capstone_static_objects $<TARGET_OBJECTS:capstone>)
    set(capstone_static_tail)
    if(TARGET capstone_x86_iter32)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
           AND (CAPSTONE_AARCH64_SUPPORT OR CAPSTONE_MIPS_SUPPORT))
            # Backends reference the alias parser indirectly. Keep its hot code
            # ahead of the optional native readers even when all are linked.
            # Keep alias rows and the mixed operand initializer after the native readers.
            set(capstone_static_tail
                "$<FILTER:$<TARGET_OBJECTS:capstone>,INCLUDE,/(AliasPatternLookup|MCInstStorage)[.]c[.]o$>"
                "$<FILTER:$<TARGET_OBJECTS:capstone>,INCLUDE,/ARMFormattedChar[.]c[.]o$>"
                "$<FILTER:$<TARGET_OBJECTS:capstone>,INCLUDE,/X86ATTRegisterOutput[.]c[.]o$>"
                "$<FILTER:$<TARGET_OBJECTS:capstone>,INCLUDE,/SStreamPrefixedImmediate[.]c[.]o$>")
            set(capstone_static_objects
                "$<FILTER:$<TARGET_OBJECTS:capstone>,EXCLUDE,/(AliasMapping|AliasPatternLookup|MCInstStorage|ARMFormattedChar|X86ATTRegisterOutput|SStreamPrefixedImmediate)[.]c[.]o$>"
                $<TARGET_OBJECTS:capstone_x86_iter32> $<TARGET_OBJECTS:capstone_x86_iter64>
                "$<FILTER:$<TARGET_OBJECTS:capstone>,INCLUDE,/AliasMapping[.]c[.]o$>")
        else()
            list(APPEND capstone_static_objects $<TARGET_OBJECTS:capstone_x86_iter32> $<TARGET_OBJECTS:capstone_x86_iter64>)
        endif()
        list(APPEND capstone_static_objects $<TARGET_OBJECTS:capstone_x86_native> ${capstone_static_tail})
    endif()
    add_library(capstone_static STATIC ${capstone_static_objects})
    # Use normal capstone name. Otherwise we get libcapstone_static.a
    set_target_properties(capstone_static PROPERTIES OUTPUT_NAME "capstone")
    if(MSVC AND CAPSTONE_BUILD_SHARED_LIBS)
        # The DLL import library also uses capstone.lib.
        set_target_properties(capstone_static PROPERTIES OUTPUT_NAME "capstone_static")
    endif()
    target_include_directories(capstone_static PUBLIC
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    )
    # Isolate the optimized reader in the measured mixed static build. GNU ld
    # places the two new sections after the existing backend code and tables.
    if(capstone_enabled_architectures STREQUAL "ARM;AARCH64;MIPS;PPC;X86;RISCV"
       AND NOT CAPSTONE_BUILD_SHARED_LIBS AND NOT CAPSTONE_BUILD_DIET
       AND NOT CAPSTONE_X86_REDUCE AND NOT CAPSTONE_X86_ATT_DISABLE
       AND CAPSTONE_USE_DEFAULT_ALLOC AND NOT CAPSTONE_OSXKERNEL_SUPPORT
       AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 18
       AND CMAKE_C_COMPILER_VERSION VERSION_LESS 19
       AND CMAKE_SIZEOF_VOID_P EQUAL 8
       AND (CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$"
            OR (CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$"
                AND CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN"))
       AND CMAKE_C_COMPILER_LINKER_ID STREQUAL "GNU"
       AND (NOT CMAKE_CXX_COMPILER_LINKER_ID OR CMAKE_CXX_COMPILER_LINKER_ID STREQUAL "GNU")
       AND NOT CMAKE_INTERPROCEDURAL_OPTIMIZATION AND NOT CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE)
        target_sources(capstone PRIVATE
            "$<$<CONFIG:Release>:arch/AArch64/AArch64RegisterNameOutput.c>")
        set_property(SOURCE arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
            COMPILE_DEFINITIONS "$<$<CONFIG:Release>:AARCH64_ISOLATED_REGISTER_APPEND>")
        # The append helper tail-calls the stream writer without a stack frame.
        # Keep its unwind entry from moving the x86 and alias text that follows.
        set_property(SOURCE arch/AArch64/AArch64RegisterNameOutput.c APPEND PROPERTY
            COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
        add_library(capstone_x86_printer_access STATIC EXCLUDE_FROM_ALL
            arch/X86/X86PrinterAccess.c arch/X86/X86PostPrinter.c)
        target_compile_definitions(capstone_x86_printer_access PRIVATE
            X86_STATIC_POSTPRINTER X86_VEX_PLAIN_DETAIL)
        target_link_libraries(capstone_x86_printer_access PRIVATE capstone_build_settings)
        set_target_properties(capstone_x86_printer_access PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)

        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
            set_property(SOURCE arch/X86/X86Disassembler.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_BARE_EVEX_NORMALIZATION_GUARD>")
            # Keep the unindented printer return on the measured mixed x86-64 build.
            set_property(SOURCE SStream.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_MIXED_STREAM_FAST_TRIM>")
            set_property(SOURCE arch/X86/X86ATTInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_ATT_REUSE_REGISTER_DETAIL>")
            set_property(SOURCE arch/X86/X86ATTInstPrinter.c arch/X86/X86PrinterAccess.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_ATT_PREORDERED_ACCESS>")
            set_property(SOURCE arch/Mips/MipsInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:MIPS_MIXED_CLOSED_DETAIL>")
            set_property(SOURCE arch/AArch64/AArch64InstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:AARCH64_MIXED_CLOSED_DETAIL>")
            set_property(SOURCE AliasPatternLookup.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_ALIAS_PRESERVE_CODE_EXTENT>")
            set_property(SOURCE arch/X86/X86Mapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_X86_MAPPING_EXTENT>")
            set_property(SOURCE arch/X86/X86Mapping.c arch/X86/X86IntelInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_X86_CACHED_EMBEDDED_OPERANDS>")
            set_property(SOURCE arch/X86/X86IntelInstPrinter.c arch/X86/X86IntelInstPrinterPrechecked.c
                APPEND PROPERTY COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_X86_INTEL_REUSE_REGISTER_MAP>")
            set_property(SOURCE arch/X86/X86IntelInstPrinterPrechecked.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_PRECHECKED_MNEMONIC_COPY;X86_PRECHECKED_INITIAL_ADDRESS_DETAIL>")
            target_sources(capstone_x86_printer_access PRIVATE
                "$<$<CONFIG:Release>:arch/ARM/ARMDetailInit.c>"
                "$<$<CONFIG:Release>:arch/AArch64/AArch64DetailInit.c>"
                "$<$<CONFIG:Release>:arch/X86/X86ATT32PlainOutput.c>"
                "$<$<CONFIG:Release>:arch/X86/X86ImplicitDetail64.c>")
            target_link_options(capstone_static INTERFACE
                "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_get_insn_id>>")
            target_link_options(capstone_static INTERFACE
                "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_decodeATT32VectorMiss>>")
            target_link_options(capstone_static INTERFACE
                "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=cs_option>>")
            set_property(SOURCE arch/X86/X86Sse64Output.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_ATTEVEX_OUTPUT>")
            if(NOT CAPSTONE_BUILD_CSTEST AND NOT CAPSTONE_BUILD_CSTOOL)
                target_compile_definitions(capstone_build_settings INTERFACE
                    "$<$<CONFIG:Release>:X86_MIXED_PUBLIC_ITER_ROUTE>")
                set_property(SOURCE arch/X86/X86DisassemblerDecoder.c
                    arch/X86/X86Vex32Output.c arch/X86/X86Sse64Output.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_MIXED_PUBLIC_AMD64_TEXT>")
                if(NOT CAPSTONE_X86_SCAN_ADAPTER)
                    set_property(SOURCE arch/X86/X86PublicPackedIterator.c arch/X86/X86PE32VectorScan.c
                        APPEND PROPERTY COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_MIXED_PUBLIC_PACKED_SCAN>")
                    target_sources(capstone PRIVATE
                        "$<$<CONFIG:Release>:arch/X86/X86PublicPackedIterator.c>")
                    set_property(SOURCE arch/X86/X86PublicPackedIterator.c
                        APPEND PROPERTY COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
                endif()
            endif()
            target_sources(capstone_x86_native PRIVATE
                "$<$<CONFIG:Release>:arch/X86/X86ATTPlainEvexOutput.c>"
                "$<$<CONFIG:Release>:arch/X86/X86Intel32VectorOutput.c>"
                "$<$<CONFIG:Release>:arch/X86/X86Intel32Movaps.c>"
                "$<$<CONFIG:Release>:arch/X86/X86Intel32VexAbs.c>"
                "$<$<CONFIG:Release>:arch/X86/X86Intel32Prefetch.c>"
                "$<$<CONFIG:Release>:arch/X86/X86ATT64ScalarMiss.c>"
                "$<$<CONFIG:Release>:arch/X86/X86Intel64ScalarMiss.c>"
                "$<$<CONFIG:Release>:arch/X86/X86GatherOutput64.c>"
                "$<$<CONFIG:Release>:arch/X86/X86NopMemory64.c>")
            # The pure C prefetch writer has no callbacks. Keep its unwind
            # records out of the shared decoder's established ELF layout.
            set_property(SOURCE arch/X86/X86Intel32VexAbs.c APPEND PROPERTY
                COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
            set_property(SOURCE arch/X86/X86Intel32Movaps.c APPEND PROPERTY
                COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
            set_property(SOURCE arch/X86/X86Intel32Prefetch.c APPEND PROPERTY
                COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
            # The pure C gather writer requires no unwinding.
            set_property(SOURCE arch/X86/X86GatherOutput64.c APPEND PROPERTY
                COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
            set_property(SOURCE arch/X86/X86EvexFpMemory64.c APPEND PROPERTY
                COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
            target_sources(capstone PRIVATE
                "$<$<CONFIG:Release>:arch/X86/X86EvexFmaMemory64.c>"
                "$<$<CONFIG:Release>:arch/X86/X86EvexFpMemory64.c>")
            set_property(SOURCE arch/X86/X86VectorOutput.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_EVEX_INT_BROADCAST>")
            set_property(SOURCE arch/X86/X86EvexMemoryOutput.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_EVEX_FMA_MEMORY;X86_AMD64_PACKED_HEX;X86_AMD64_OUTLINE_PACKED_HEX>")
            set_property(SOURCE arch/X86/X86VectorFallback64.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_FINAL_SCALAR_MISS>")
            set_property(SOURCE arch/X86/X86RegisterFallback32.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_INTEL32_VECTOR_MISS>")
            target_link_options(capstone_static INTERFACE
                "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_decodeRegisterFallback32>>")
            set_property(SOURCE arch/RISCV/RISCVInstPrinter.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_MIXED_SHORT_REGISTER_APPEND>")
            set_property(SOURCE arch/RISCV/RISCVMapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_MIXED_GROUP_PREFIX>")
            set_property(SOURCE arch/PowerPC/PPCMapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:PPC_MIXED_SHORT_METADATA>")
            set_property(SOURCE arch/ARM/ARMDetailInit.c arch/RISCV/RISCVDisassembler.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_MIXED_UNCONDITIONAL_OPCODES>")
            set_property(SOURCE arch/RISCV/RISCVDisassembler.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:RISCV_MIXED_COMPRESSED_SCAN_ROWS>")
            set_property(SOURCE arch/ARM/ARMDetailInit.c arch/ARM/ARMMapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:ARM_MIXED_A32_SCAN>")
            set_property(SOURCE arch/ARM/ARMDetailInit.c arch/Mips/MipsMapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:MIPS_MIXED_CLASSIC_SCAN>")
            set_property(SOURCE arch/ARM/ARMDetailInit.c arch/AArch64/AArch64Mapping.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_AARCH64_MIXED_SCAN>")
            target_sources(capstone PRIVATE "$<$<CONFIG:Release>:arch/RISCV/RISCVRegisterAppend.c>")
        endif()
        set(access_layout "${CMAKE_CURRENT_SOURCE_DIR}/arch/X86/X86PrinterAccess.ld")
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
            set(access_layout "${CMAKE_CURRENT_SOURCE_DIR}/arch/X86/X86PrinterAccessAArch64.ld")
            target_compile_definitions(capstone_build_settings INTERFACE
                "$<$<CONFIG:Release>:X86_AARCH64_ATT_MISS_WRAP>")
            target_link_options(capstone_static INTERFACE
                "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_decodeI386Full>>")
        else()
            set_property(SOURCE cs.c arch/X86/X86MemoryFallback32.c arch/X86/X86Vex32Output.c APPEND PROPERTY
                COMPILE_DEFINITIONS "$<$<CONFIG:Release>:CAPSTONE_X86_ATT_PRIVATE_RECORDS>")
            if(NOT CAPSTONE_X86_SCAN_ADAPTER)
                # The wrapper references the original member. Visit it first
                # so GNU ld pulls the original scanner in its usual order.
                get_target_property(native_sources capstone_x86_native SOURCES)
                list(PREPEND native_sources "$<$<CONFIG:Release>:arch/X86/X86BatchScan32.c>")
                set_property(TARGET capstone_x86_native PROPERTY SOURCES "${native_sources}")
                set_property(SOURCE arch/X86/X86BatchScan.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_PE32_SCAN_BASELINE_ALIAS>")
                target_sources(capstone PRIVATE
                    "$<$<CONFIG:Release>:arch/X86/X86PE32VectorScan.c>")
                set_property(SOURCE arch/X86/X86DisassemblerDecoder.c arch/X86/X86EvexScan.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_PE32_PUBLIC_VECTOR_SCAN>")
                set_property(SOURCE arch/X86/X86DisassemblerDecoder.c arch/X86/X86Disassembler.c
                    arch/X86/X86PublicScan.c arch/X86/X86Mapping.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_AMD64_EARLY_BARE_SCAN>")
                set_property(SOURCE arch/X86/X86PE32VectorScan.c APPEND PROPERTY
                    COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
                target_sources(capstone_x86_printer_access PRIVATE
                    "$<$<CONFIG:Release>:arch/X86/X86PublicScan.c>")
                set_property(SOURCE arch/X86/X86PublicScan.c APPEND PROPERTY
                    COMPILE_OPTIONS -fno-unwind-tables -fno-asynchronous-unwind-tables)
                target_link_options(capstone_static INTERFACE
                    "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_getInstructionAfterExtensions>>")
                set_property(SOURCE arch/X86/X86BatchScan32.c APPEND PROPERTY
                    COMPILE_DEFINITIONS "$<$<CONFIG:Release>:X86_BATCH_FALLBACK_ADDRESS>")
                target_link_options(capstone_static INTERFACE
                    "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_scanNativeBatch>>")
            endif()
        endif()
        target_link_libraries(capstone_static INTERFACE
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:capstone_x86_printer_access>>")
        target_link_options(capstone_static INTERFACE
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_get_op_access>>"
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_option>>"
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:--wrap=X86_postprinter>>"
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:LINKER:-T,${access_layout}>>")
        set_property(TARGET capstone_static APPEND PROPERTY INTERFACE_LINK_DEPENDS
            "$<BUILD_INTERFACE:$<$<CONFIG:Release>:${access_layout}>>")
    endif()
endif()

# Offline generation and comparison must use the same private handle layout
# and static link interface as the decoder they exercise. Neither tool ships.
if(CAPSTONE_X86_SUPPORT AND CAPSTONE_BUILD_STATIC_LIBS AND NOT CAPSTONE_BUILD_DIET
   AND NOT CAPSTONE_X86_REDUCE AND NOT CAPSTONE_X86_SCAN_ADAPTER
   AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN"
   AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    if(capstone_link_word_readers)
        set(capstone_word_tool x86_verify)
        add_executable(x86_word_scan EXCLUDE_FROM_ALL suite/synctools/x86_word_scan.cpp)
        target_compile_features(x86_word_scan PRIVATE cxx_std_17)
        if(UNIX)
            target_link_libraries(x86_word_scan PRIVATE pthread)
        endif()
    else()
        set(capstone_word_tool x86_templates)
    endif()
    add_executable(${capstone_word_tool} EXCLUDE_FROM_ALL suite/synctools/${capstone_word_tool}.cpp)
    target_compile_features(${capstone_word_tool} PRIVATE cxx_std_17)
    target_link_libraries(${capstone_word_tool} PRIVATE capstone_static capstone_build_settings)
    if(UNIX)
        target_link_libraries(${capstone_word_tool} PRIVATE pthread)
    endif()
endif()

if(CAPSTONE_BUILD_SHARED_LIBS)
    add_library(capstone_shared SHARED $<TARGET_OBJECTS:capstone> ${capstone_x86_objects})
    # Use normal capstone name. Otherwise we get libcapstone_shared.so
    set_target_properties(capstone_shared PROPERTIES OUTPUT_NAME "capstone")
    set_target_properties(capstone_shared PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
    )
    target_include_directories(capstone_shared PUBLIC
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    )
    target_compile_definitions(capstone_build_settings INTERFACE CAPSTONE_SHARED)
    # Build pdb file for dll on Windows
    if(MSVC)
        message("Enabling PDB for Windows")
        set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} /Zi")
        set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} /DEBUG")
    endif()
endif()

# Fuzzer if this is moved to it's own CMakeLists.txt (as it should be)
# the OSS fuzzer build fails. And must be fixed.
# Simply because it builds the fuzzer there again with hard-coded paths.
# See: https://github.com/google/oss-fuzz/blob/master/projects/capstone/build.sh
# and: https://github.com/capstone-engine/capstone/issues/2454
add_executable(fuzz_disasm ${PROJECT_SOURCE_DIR}/suite/fuzz/onefile.c ${PROJECT_SOURCE_DIR}/suite/fuzz/fuzz_disasm.c ${PROJECT_SOURCE_DIR}/suite/fuzz/platform.c)
target_link_libraries(fuzz_disasm PRIVATE capstone)

source_group("Source\\Engine" FILES ${SOURCES_ENGINE})
source_group("Source\\ARM" FILES ${SOURCES_ARM})
source_group("Source\\AARCH64" FILES ${SOURCES_AARCH64})
source_group("Source\\Mips" FILES ${SOURCES_MIPS})
source_group("Source\\PowerPC" FILES ${SOURCES_PPC})
source_group("Source\\Sparc" FILES ${SOURCES_SPARC})
source_group("Source\\SystemZ" FILES ${SOURCES_SYSTEMZ})
source_group("Source\\X86" FILES ${SOURCES_X86} ${SOURCES_X86_NUMBERS})
source_group("Source\\XCore" FILES ${SOURCES_XCORE})
source_group("Source\\M68K" FILES ${SOURCES_M68K})
source_group("Source\\TMS320C64x" FILES ${SOURCES_TMS320C64X})
source_group("Source\\M680X" FILES ${SOURCES_M680X})
source_group("Source\\EVM" FILES ${SOURCES_EVM})
source_group("Source\\WASM" FILES ${SOURCES_WASM})
source_group("Source\\MOS65XX" FILES ${SOURCES_MOS65XX})
source_group("Source\\BPF" FILES ${SOURCES_BPF})
source_group("Source\\RISCV" FILES ${SOURCES_RISCV})
source_group("Source\\SH" FILES ${SOURCES_SH})
source_group("Source\\TriCore" FILES ${SOURCES_TRICORE})
source_group("Source\\Alpha" FILES ${SOURCES_ALPHA})
source_group("Source\\HPPA" FILES ${SOURCES_HPPA})
source_group("Source\\LoongArch" FILES ${SOURCES_LOONGARCH})
source_group("Source\\Xtensa" FILES ${SOURCES_XTENSA})
source_group("Source\\ARC" FILES ${SOURCES_ARC})

source_group("Include\\Common" FILES ${HEADERS_COMMON})
source_group("Include\\Engine" FILES ${HEADERS_ENGINE})
source_group("Include\\ARM" FILES ${HEADERS_ARM})
source_group("Include\\AARCH64" FILES ${HEADERS_AARCH64})
source_group("Include\\Mips" FILES ${HEADERS_MIPS})
source_group("Include\\PowerPC" FILES ${HEADERS_PPC})
source_group("Include\\Sparc" FILES ${HEADERS_SPARC})
source_group("Include\\SystemZ" FILES ${HEADERS_SYSTEMZ})
source_group("Include\\X86" FILES ${HEADERS_X86})
source_group("Include\\XCore" FILES ${HEADERS_XCORE})
source_group("Include\\M68K" FILES ${HEADERS_M68K})
source_group("Include\\TMS320C64x" FILES ${HEADERS_TMS320C64X})
source_group("Include\\M680X" FILES ${HEADERS_MC680X})
source_group("Include\\EVM" FILES ${HEADERS_EVM})
source_group("Include\\WASM" FILES ${HEADERS_WASM})
source_group("Include\\MOS65XX" FILES ${HEADERS_MOS65XX})
source_group("Include\\BPF" FILES ${HEADERS_BPF})
source_group("Include\\RISCV" FILES ${HEADERS_RISCV})
source_group("Include\\SH" FILES ${HEADERS_SH})
source_group("Include\\TriCore" FILES ${HEADERS_TRICORE})
source_group("Include\\Alpha" FILES ${HEADERS_ALPHA})
source_group("Include\\HPPA" FILES ${HEADERS_HPPA})
source_group("Include\\LoongArch" FILES ${HEADERS_LOONGARCH})
source_group("Include\\Xtensa" FILES ${HEADERS_XTENSA})
source_group("Include\\ARC" FILES ${HEADERS_ARC})

## installation
if(CAPSTONE_INSTALL)
    include(GNUInstallDirs)
    install(FILES ${HEADERS_COMMON} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/capstone)
    install(FILES ${HEADERS_INC} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/capstone/inc)

    # Support absolute installation paths (discussion: https://github.com/NixOS/nixpkgs/issues/144170)
    if(IS_ABSOLUTE ${CMAKE_INSTALL_LIBDIR})
        set(CAPSTONE_PKGCONFIG_INSTALL_LIBDIR ${CMAKE_INSTALL_LIBDIR})
        set(CAPSTONE_CMAKE_INSTALL_LIBDIR ${CMAKE_INSTALL_LIBDIR})
    else()
        set(CAPSTONE_PKGCONFIG_INSTALL_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
        set(CAPSTONE_CMAKE_INSTALL_LIBDIR "\${PACKAGE_PREFIX_DIR}/${CMAKE_INSTALL_LIBDIR}")
    endif()
    if(IS_ABSOLUTE ${CMAKE_INSTALL_INCLUDEDIR})
        set(CAPSTONE_PKGCONFIG_INSTALL_INCLUDEDIR ${CMAKE_INSTALL_INCLUDEDIR})
        set(CAPSTONE_CMAKE_INSTALL_INCLUDEDIR ${CMAKE_INSTALL_INCLUDEDIR})
    else()
        set(CAPSTONE_PKGCONFIG_INSTALL_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
        set(CAPSTONE_CMAKE_INSTALL_INCLUDEDIR "\${PACKAGE_PREFIX_DIR}/${CMAKE_INSTALL_INCLUDEDIR}")
    endif()

    configure_file(capstone.pc.in ${CMAKE_BINARY_DIR}/capstone.pc @ONLY)
    install(FILES ${CMAKE_BINARY_DIR}/capstone.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

    include(CMakePackageConfigHelpers)
    set(CAPSTONE_CMAKE_CONFIG_INSTALL_DIR "${CMAKE_INSTALL_LIBDIR}/cmake/capstone")
    configure_package_config_file(
        capstone-config.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/capstone-config.cmake
        INSTALL_DESTINATION ${CAPSTONE_CMAKE_CONFIG_INSTALL_DIR}
    )
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/capstone-config-version.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )

    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/capstone-config.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/capstone-config-version.cmake"
        DESTINATION ${CAPSTONE_CMAKE_CONFIG_INSTALL_DIR}
    )

    if(CAPSTONE_BUILD_SHARED_LIBS)
        set(LIB_INSTALL_TARGETS capstone_shared)
    endif()

    if (CAPSTONE_BUILD_STATIC_LIBS)
        set(LIB_INSTALL_TARGETS ${LIB_INSTALL_TARGETS} capstone_static)
    endif()

    install(TARGETS ${LIB_INSTALL_TARGETS}
        EXPORT capstone-targets
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    )

    install(EXPORT capstone-targets
            NAMESPACE capstone::
            DESTINATION ${CAPSTONE_CMAKE_CONFIG_INSTALL_DIR}
    )

    if (MSVC AND CAPSTONE_BUILD_SHARED_LIBS)
        install(FILES
            $<TARGET_PDB_FILE:capstone_shared>
            DESTINATION ${CMAKE_INSTALL_BINDIR}
            OPTIONAL
        )
    endif()

    # uninstall target
    if(NOT TARGET UNINSTALL)
        configure_file(
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake_uninstall.cmake.in"
            "${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
            IMMEDIATE @ONLY
        )
        add_custom_target(UNINSTALL COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake)
        set_target_properties(UNINSTALL PROPERTIES
            FOLDER CMakePredefinedTargets
        )
    endif()
endif()

if(CAPSTONE_BUILD_CSTOOL)
    set(CSTOOL_SRC ${CSTOOL_SRC} cstool/getopt.c cstool/cstool.c)
    add_executable(cstool ${CSTOOL_SRC})
    target_link_libraries(cstool PRIVATE capstone)

    if(CAPSTONE_INSTALL)
        install(TARGETS cstool EXPORT capstone-targets DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
endif()

find_program(VALGRIND_BIN NAMES valgrind)
if(CAPSTONE_BUILD_CSTEST)
    enable_testing()
    set(CSTEST_DIR ${PROJECT_SOURCE_DIR}/suite/cstest)
    add_subdirectory(${CSTEST_DIR})

    # Integration and unit tests
    set(TESTS_INTEGRATION_DIR ${PROJECT_SOURCE_DIR}/tests/integration)
    add_subdirectory(${TESTS_INTEGRATION_DIR})
    set(TESTS_UNIT_DIR ${PROJECT_SOURCE_DIR}/tests/unit)
    add_subdirectory(${TESTS_UNIT_DIR})
endif()

# Include CPack
if(PROJECT_IS_TOP_LEVEL)
    set(CPACK_PROJECT_CONFIG_FILE "${PROJECT_SOURCE_DIR}/CPackConfig.cmake")
    include(CPackConfig.txt)
endif()
