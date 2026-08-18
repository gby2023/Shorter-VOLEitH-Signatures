#include <array>
#include <cstdint>

#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/catch_test_macros.hpp>

#include "benchmark_platform.hpp"
#include "sdsign_test_helpers.hpp"
#include "pkp_owf.hpp"

namespace
{
template <typename P> void bench_keygen_case()
{
    sdsign::test_helpers::configure_benchmark_thread();
    std::array<uint8_t, sdsign::test_helpers::pk_bytes<P>> pk{};
    std::array<uint8_t, sdsign::test_helpers::sk_bytes<P>> sk{};
    std::size_t counter = 1;
    BENCHMARK("keygen") { return sdsign::test_helpers::keygen<P>(pk.data(), sk.data(), counter); };
}
} // namespace

#define SDSIGN_KEYGEN_CASE(sec, sec_value, param, param_value, variant, variant_value, set,         \
                           set_value)                                                              \
    TEST_CASE("bench rsd keygen " #sec " " #param " " #variant " " #set,                       \
              "[.][bench][rsd][keygen][" #sec "][" #variant "][" #param "][" #set "]")         \
    {                                                                                              \
        bench_keygen_case<sdsign::test_helpers::rsd_param<                                         \
            sdsign::secpar::sec_value, sdsign::proof_system_variant::variant_value,                 \
            sdsign::proof_system_set::set_value, param_value>>();                                   \
    }

#define SDSIGN_KEYGEN_CASES(sec, sec_value, param, param_value, variant, variant_value)             \
    SDSIGN_KEYGEN_CASE(sec, sec_value, param, param_value, variant, variant_value, set0, set0)      \
    SDSIGN_KEYGEN_CASE(sec, sec_value, param, param_value, variant, variant_value, set1, set1)

#define PKP_KEYGEN_CASE(sec, param, variant, type)                                                 \
    TEST_CASE("bench pkp keygen " #sec " " #param " " #variant,                                 \
              "[.][bench][pkp][keygen][" #sec "][" #variant "][" #param "]")                   \
    {                                                                                               \
        bench_keygen_case<type>();                                                                  \
    }

SDSIGN_KEYGEN_CASES(128, L1, p0, 0, s, s)
SDSIGN_KEYGEN_CASES(128, L1, p0, 0, f, f)
SDSIGN_KEYGEN_CASES(128, L1, p1, 1, s, s)
SDSIGN_KEYGEN_CASES(128, L1, p1, 1, f, f)
SDSIGN_KEYGEN_CASES(192, L3, p0, 0, s, s)
SDSIGN_KEYGEN_CASES(192, L3, p0, 0, f, f)
SDSIGN_KEYGEN_CASES(192, L3, p1, 1, s, s)
SDSIGN_KEYGEN_CASES(192, L3, p1, 1, f, f)
SDSIGN_KEYGEN_CASES(256, L5, p0, 0, s, s)
SDSIGN_KEYGEN_CASES(256, L5, p0, 0, f, f)
SDSIGN_KEYGEN_CASES(256, L5, p1, 1, s, s)
SDSIGN_KEYGEN_CASES(256, L5, p1, 1, f, f)

PKP_KEYGEN_CASE(128, p0, s, sdsign::pkp_128_s)
PKP_KEYGEN_CASE(128, p0, f, sdsign::pkp_128_f)
PKP_KEYGEN_CASE(192, p0, s, sdsign::pkp_192_s)
PKP_KEYGEN_CASE(192, p0, f, sdsign::pkp_192_f)
PKP_KEYGEN_CASE(256, p0, s, sdsign::pkp_256_s)
PKP_KEYGEN_CASE(256, p0, f, sdsign::pkp_256_f)
