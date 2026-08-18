#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "benchmark_platform.hpp"
#include "sdsign_test_helpers.hpp"
#include "pkp_owf.hpp"

#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/catch_test_macros.hpp>

namespace
{
template <typename P> void bench_verify_case()
{
    sdsign::test_helpers::configure_benchmark_thread();
    std::array<uint8_t, sdsign::test_helpers::sk_bytes<P>> sk{};
    std::array<uint8_t, sdsign::test_helpers::pk_bytes<P>> pk{};
    std::size_t keygen_counter = 1;
    std::size_t sign_counter = 1;
    REQUIRE(sdsign::test_helpers::keygen<P>(pk.data(), sk.data(), keygen_counter) == 0);

    const std::string message = "SDSign signature scheme";
    std::vector<uint8_t> signature(sdsign::test_helpers::sig_bytes<P>);
    REQUIRE(sdsign::test_helpers::sign<P>(signature.data(),
                                    reinterpret_cast<const uint8_t*>(message.data()),
                                    message.size(), sk.data(), sign_counter) == 0);
    REQUIRE(sdsign::test_helpers::verify<P>(signature.data(),
                                      reinterpret_cast<const uint8_t*>(message.data()),
                                      message.size(), pk.data()) == 0);

    BENCHMARK("verify")
    {
        return sdsign::test_helpers::verify<P>(signature.data(),
                                         reinterpret_cast<const uint8_t*>(message.data()),
                                         message.size(), pk.data());
    };
}
} // namespace

#define SDSIGN_VERIFY_CASE(sec, sec_value, param, param_value, variant, variant_value, set,         \
                           set_value)                                                              \
    TEST_CASE("bench rsd verify " #sec " " #param " " #variant " " #set,                       \
              "[.][bench][rsd][verify][" #sec "][" #variant "][" #param "][" #set "]")         \
    {                                                                                               \
        bench_verify_case<sdsign::test_helpers::rsd_param<                                         \
            sdsign::secpar::sec_value, sdsign::proof_system_variant::variant_value,                 \
            sdsign::proof_system_set::set_value, param_value>>();                                   \
    }

#define SDSIGN_VERIFY_CASES(sec, sec_value, param, param_value, variant, variant_value)             \
    SDSIGN_VERIFY_CASE(sec, sec_value, param, param_value, variant, variant_value, set0, set0)      \
    SDSIGN_VERIFY_CASE(sec, sec_value, param, param_value, variant, variant_value, set1, set1)

#define PKP_VERIFY_CASE(sec, param, variant, type)                                                 \
    TEST_CASE("bench pkp verify " #sec " " #param " " #variant,                                 \
              "[.][bench][pkp][verify][" #sec "][" #variant "][" #param "]")                   \
    {                                                                                               \
        bench_verify_case<type>();                                                                  \
    }

SDSIGN_VERIFY_CASES(128, L1, p0, 0, s, s)
SDSIGN_VERIFY_CASES(128, L1, p0, 0, f, f)
SDSIGN_VERIFY_CASES(128, L1, p1, 1, s, s)
SDSIGN_VERIFY_CASES(128, L1, p1, 1, f, f)
SDSIGN_VERIFY_CASES(192, L3, p0, 0, s, s)
SDSIGN_VERIFY_CASES(192, L3, p0, 0, f, f)
SDSIGN_VERIFY_CASES(192, L3, p1, 1, s, s)
SDSIGN_VERIFY_CASES(192, L3, p1, 1, f, f)
SDSIGN_VERIFY_CASES(256, L5, p0, 0, s, s)
SDSIGN_VERIFY_CASES(256, L5, p0, 0, f, f)
SDSIGN_VERIFY_CASES(256, L5, p1, 1, s, s)
SDSIGN_VERIFY_CASES(256, L5, p1, 1, f, f)

PKP_VERIFY_CASE(128, p0, s, sdsign::pkp_128_s)
PKP_VERIFY_CASE(128, p0, f, sdsign::pkp_128_f)
PKP_VERIFY_CASE(192, p0, s, sdsign::pkp_192_s)
PKP_VERIFY_CASE(192, p0, f, sdsign::pkp_192_f)
PKP_VERIFY_CASE(256, p0, s, sdsign::pkp_256_s)
PKP_VERIFY_CASE(256, p0, f, sdsign::pkp_256_f)
