# Vendored libsodium — https://github.com/jedisct1/libsodium
# Source: stable branch @ db1238f0a509de16b4bc323def5e68fdee78adda (1.0.22)
# Upstream license: ISC (see LICENSE in this directory). Do not modify upstream
# sources; build wiring lives in this file only.
#
# Compiled without a configure-generated config.h: optional feature macros are
# FEATURE-DETECTED here at configure time (三方审计三十八轮). Upstream guards
# everything with #ifdef; with no macros at all (the old recipe: only
# CONFIGURED=1 to silence the "undocumented build method" warning),
# sodium_malloc()/sodium_free() silently degrade to plain malloc()/free() on
# non-Windows — no guard pages, no canary, no mlock — while our docs described
# the guarded allocator. Windows takes the WINAPI_DESKTOP path automatically
# (host tests always ran guarded); the gap was the Android product build.
# Detection is link-checked per build tree (host gcc + every NDK ABI), not
# hand-enabled per platform: a macro is set only when the symbol actually
# links. utils.c needs, for the guarded allocator: HAVE_SYS_MMAN_H (pulls
# <sys/mman.h>: MAP_ANON/PROT_*), HAVE_MMAP (mmap alloc), HAVE_MPROTECT
# (guard pages; survives its own PROT_* sanity undef), HAVE_MLOCK (mlock;
# sodium_malloc treats lock failure as non-fatal), HAVE_MADVISE
# (MADV_DONTDUMP), HAVE_SYSCONF (real page size; otherwise the 64KiB
# DEFAULT_PAGE_SIZE fallback still works, just over-allocates),
# HAVE_POSIX_MEMALIGN (aligned-alloc fallback where mmap is absent).

set(SWX_SODIUM_VERSION      "1.0.22")
set(SWX_SODIUM_LIBVER_MAJOR 26)
set(SWX_SODIUM_LIBVER_MINOR 4)

# version.h.in placeholders (host gcc passes empty macros with a warning;
# NDK clang rejects them as errors — they must always be defined).
set(VERSION                     "${SWX_SODIUM_VERSION}")
set(SODIUM_LIBRARY_VERSION_MAJOR "${SWX_SODIUM_LIBVER_MAJOR}")
set(SODIUM_LIBRARY_VERSION_MINOR "${SWX_SODIUM_LIBVER_MINOR}")
set(SODIUM_LIBRARY_MINIMAL_DEF   "")

file(GLOB_RECURSE SWX_SODIUM_SRC CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/src/libsodium/*.c")

add_library(sodium STATIC ${SWX_SODIUM_SRC})

set(SWX_SODIUM_DEFS CONFIGURED=1)
if(NOT WIN32)
    include(CheckIncludeFile)
    include(CheckFunctionExists)
    check_include_file("sys/mman.h" HAVE_SYS_MMAN_H)
    if(HAVE_SYS_MMAN_H)
        check_function_exists(mmap         HAVE_MMAP)
        check_function_exists(mprotect     HAVE_MPROTECT)
        check_function_exists(madvise      HAVE_MADVISE)
        check_function_exists(mlock        HAVE_MLOCK)
    endif()
    check_function_exists(sysconf         HAVE_SYSCONF)
    check_function_exists(posix_memalign  HAVE_POSIX_MEMALIGN)
    foreach(_m HAVE_SYS_MMAN_H HAVE_MMAP HAVE_MPROTECT HAVE_MADVISE
              HAVE_MLOCK HAVE_SYSCONF HAVE_POSIX_MEMALIGN)
        if(${_m})
            list(APPEND SWX_SODIUM_DEFS ${_m})
        endif()
    endforeach()
endif()
message(STATUS "libsodium feature macros: ${SWX_SODIUM_DEFS}")

# Generated twice: flat for version.c (which does #include "version.h"),
# and under sodium/ for <sodium.h> (which does #include "sodium/version.h").
# Both are quoted includes resolved via the include paths below; upstream
# sources stay untouched. version.h.in's own #include "export.h" resolves
# via include/sodium.
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/src/libsodium/include/sodium/version.h.in"
               "${CMAKE_CURRENT_BINARY_DIR}/version.h" @ONLY)
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/src/libsodium/include/sodium/version.h.in"
               "${CMAKE_CURRENT_BINARY_DIR}/sodium/version.h" @ONLY)

target_include_directories(sodium PUBLIC
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/libsodium/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/libsodium/include/sodium")
target_compile_definitions(sodium PRIVATE ${SWX_SODIUM_DEFS})
