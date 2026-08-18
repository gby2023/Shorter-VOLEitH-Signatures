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

TEST_CASE("sdsign keygen scaffold", "[sdsign][keygen]")
{
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<params_t>> pk{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<params_t>> sk{};
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<params_t>> pk_repeat{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<params_t>> sk_repeat{};
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<params_t>> derived_pk{};
    std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<params_t>> random_seed{};
    for (std::size_t i = 0; i < random_seed.size(); ++i)
        random_seed[i] = static_cast<uint8_t>(i + 1);

    REQUIRE(sdsign::sdsign_keygen<params_t>(pk.data(), sk.data(), random_seed.data(),
                                        random_seed.size()));
    REQUIRE(sdsign::sdsign_keygen<params_t>(pk_repeat.data(), sk_repeat.data(), random_seed.data(),
                                        random_seed.size()));
    REQUIRE_FALSE(sdsign::sdsign_keygen<params_t>(pk_repeat.data(), sk_repeat.data(),
                                             random_seed.data(), random_seed.size() - 1));
    REQUIRE(pk_repeat == pk);
    REQUIRE(sk_repeat == sk);
    REQUIRE(sdsign::sdsign_derive_public_key<params_t>(derived_pk.data(), sk.data()));
    REQUIRE(derived_pk == pk);

    sdsign::sdsign_secret_key<params_t> unpacked_sk{};
    sdsign::sdsign_public_key<params_t> unpacked_pk{};
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<params_t>> repacked_pk{};

    REQUIRE(sdsign::sdsign_unpack_secret_key<params_t>(&unpacked_sk, sk.data()));
    sdsign::sdsign_unpack_public_key<params_t>(&unpacked_pk, pk.data());
    sdsign::sdsign_pack_public_key<params_t>(repacked_pk.data(), &unpacked_pk);
    REQUIRE(repacked_pk == pk);
    REQUIRE(sdsign::sdsign_unpack_sk_and_get_pubkey<params_t>(repacked_pk.data(), sk.data(),
                                                              &unpacked_sk));
    REQUIRE(repacked_pk == pk);
}
#include "rsd_parameters.hpp"
