# Host test entry — build & run from the repository root:
#   cmake -S app/src/main/cpp/tests -B build/host -DCMAKE_BUILD_TYPE=Release
#   cmake --build build/host -j && ctest --test-dir build/host --output-on-failure
cmake_minimum_required(VERSION 3.18)
project(swx_host_tests LANGUAGES C)

enable_testing()

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../libsodium"
                 "${CMAKE_CURRENT_BINARY_DIR}/libsodium")
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../spake2"
                 "${CMAKE_CURRENT_BINARY_DIR}/spake2")
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../core"
                 "${CMAKE_CURRENT_BINARY_DIR}/core")

function(swx_add_test name)
    add_executable(${name} ${name}.c)
    target_link_libraries(${name} PRIVATE swx_core spake2 sodium)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

swx_add_test(test_frame)
swx_add_test(test_session)

# 密文语种伪装 (§16): 语言包是 app assets 内置件, 路径经编译定义传入
add_executable(test_disguise test_disguise.c)
target_link_libraries(test_disguise PRIVATE swx_core spake2 sodium)
target_compile_definitions(test_disguise PRIVATE
    SWX_TEST_PACK="${CMAKE_CURRENT_SOURCE_DIR}/../../assets/packs/zh-simplified.bin")
add_test(NAME test_disguise COMMAND test_disguise)

# 恶意语言包结构白盒断言(批EE 二十三轮):include 核心实现获得
# static 符号(ctx_build/dsg_work),断言 evil2 构造出 ≥7500 互不
# 相邻区间——批DD 的 evil1 白盒实测仅 1 个合并区间(字典序连续
# 后缀的余段区间全重叠),线性扫描回归缺结构前提;rd* 系列为
# swx_disguise.c 本体 static,include 后自含,仅链 sodium
add_executable(test_evil_ctx test_evil_ctx.c)
target_link_libraries(test_evil_ctx PRIVATE sodium)
target_compile_definitions(test_evil_ctx PRIVATE
    SWX_TEST_PACK="${CMAKE_CURRENT_SOURCE_DIR}/../../assets/packs/zh-simplified.bin")
add_test(NAME test_evil_ctx COMMAND test_evil_ctx)

# Vendored-library self-test: replicates the upstream BoringSSL test matrix
# (spake25519_test.cc) — same password matches, wrong password / wrong names
# diverge, every corrupted share bit kills the pairing.
swx_add_test(test_spake2)

# Deterministic wire-spec vectors; self-verifies against the core and emits
# JSON to stdout (docs/vectors.json is the committed output).
# SWX_TEST_PACK 编译期注入绝对路径: ctest 从 build 目录调用本程序,
# cwd 相对路径解析不到仓根(CI 教训, 见 vector_gen.c 的 SWX_TEST_PACK 注释)
add_executable(vector_gen vector_gen.c)
target_link_libraries(vector_gen PRIVATE swx_core spake2 sodium)
target_compile_definitions(vector_gen PRIVATE
    SWX_TEST_PACK="${CMAKE_CURRENT_SOURCE_DIR}/../../assets/packs/zh-simplified.bin")
add_test(NAME vector_gen_selfcheck COMMAND vector_gen)

# 密度毫位校准实测工具(批C'):构表工序的 H_mb 校准值输入,跑法手动
# (cal_density <pack.bin> [frames]),不注册 ctest——产出是工序输入
# 而非回归断言;zh 5880 即本工具口径的历史实测。
add_executable(cal_density cal_density.c)
target_link_libraries(cal_density PRIVATE swx_core spake2 sodium)

# 配对码词数预算回归(2026-12 真机回归修复):33B 邀请/64B 回复在
# 任意收录包上 seal+往返;三包各注册一条(en/ru 是当年漏测面)。
add_executable(test_pair_budget test_pair_budget.c)
target_link_libraries(test_pair_budget PRIVATE swx_core spake2 sodium)
foreach(pk zh-simplified en ru)
    add_test(NAME test_pair_budget_${pk} COMMAND test_pair_budget
        "${CMAKE_CURRENT_SOURCE_DIR}/../../assets/packs/${pk}.bin")
endforeach()

# 语言包加载器模糊测试(批E',批D' 导入通道开放的对抗面):确定性
# PRNG 四类结构变异万次喂 swx_pack_load,断言零崩溃+拒收不半建对象;
# 包路径注入与 test_disguise 同款。
add_executable(test_pack_fuzz test_pack_fuzz.c)
target_link_libraries(test_pack_fuzz PRIVATE swx_core spake2 sodium)
target_compile_definitions(test_pack_fuzz PRIVATE
    SWX_TEST_PACK="${CMAKE_CURRENT_SOURCE_DIR}/../../assets/packs/zh-simplified.bin")
add_test(NAME test_pack_fuzz COMMAND test_pack_fuzz)
