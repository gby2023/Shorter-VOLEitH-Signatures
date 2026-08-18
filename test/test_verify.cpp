#include "rsd_parameters.hpp"
#include "sdsign.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{
using params_t = sdsign::sdsign_128_s;
}

TEST_CASE("sdsign verify scaffold", "[sdsign][verify]")
{
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<params_t>> pk{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<params_t>> sk{};
    std::array<uint8_t, sdsign::SDSIGN_SIGNATURE_BYTES<params_t>> sig{};
    std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<params_t>> keygen_random_seed{};
    const std::array<uint8_t, 8> random_seed = {9, 8, 7, 6, 5, 4, 3, 2};
    constexpr uint8_t msg[] = {'s', 'd', 's', 'i', 'g', 'n'};
    for (std::size_t i = 0; i < keygen_random_seed.size(); ++i)
        keygen_random_seed[i] = static_cast<uint8_t>(i + 1);

    REQUIRE(sdsign::sdsign_keygen<params_t>(pk.data(), sk.data(), keygen_random_seed.data(),
                                        keygen_random_seed.size()));
    REQUIRE(sdsign::sdsign_sign<params_t>(sig.data(), msg, sizeof(msg), sk.data(),
                                          random_seed.data(), random_seed.size()));
    REQUIRE(sdsign::sdsign_verify<params_t>(sig.data(), msg, sizeof(msg), pk.data()));

    sig.back() ^= 0x01;
    REQUIRE_FALSE(sdsign::sdsign_verify<params_t>(sig.data(), msg, sizeof(msg), pk.data()));
}
#include "rsd_parameters.hpp"
