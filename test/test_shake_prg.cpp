// Differential tests for the single-permutation SHAKE x4 fast path in
// src/hash.hpp.
//
// Every case compares against shake_prg_generic, which is the original
// unaccelerated sponge implementation, and requires byte-for-byte equality.
// Both state-access modes of the fast path are exercised explicitly, so the
// AddBytes/ExtractBytes fallback is covered even on a machine whose back-end
// passes the raw-layout probe (and the raw mode is still validated for
// self-consistency on a machine where the probe fails, without ever being
// enabled there in production code).

#include "block.hpp"
#include "hash.hpp"
#include "vole_parameters.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace
{

using namespace sdsign;

template <secpar S> std::vector<block_secpar<S>> make_keys(size_t num_keys, unsigned int salt)
{
    std::vector<block_secpar<S>> keys(num_keys);
    auto* bytes = reinterpret_cast<unsigned char*>(keys.data());
    for (size_t i = 0; i < num_keys * sizeof(block_secpar<S>); ++i)
        bytes[i] = static_cast<unsigned char>(1 + 31 * salt + 7 * i + (i >> 5));
    return keys;
}

block128 make_iv(unsigned int salt)
{
    unsigned char raw[sizeof(block128)];
    for (size_t i = 0; i < sizeof(raw); ++i)
        raw[i] = static_cast<unsigned char>(0x5a + 13 * salt + 3 * i);
    block128 iv;
    memcpy(&iv, raw, sizeof(iv));
    return iv;
}

// Compare the full shake_prg_impl dispatcher against the reference sponge.
template <secpar S> void check_prg_matches_reference(size_t num_keys, size_t num_bytes,
                                                     unsigned int salt)
{
    const auto keys = make_keys<S>(num_keys, salt);
    const block128 iv = make_iv(salt);
    const uint32_t tweak = 0xa5b6c7d8u ^ (salt * 0x01010101u);

    std::vector<uint8_t> fast(num_keys * num_bytes, 0xcd);
    std::vector<uint8_t> reference(num_keys * num_bytes, 0x37);

    shake_prg_impl<S>(keys.data(), iv, tweak, num_keys, num_bytes, fast.data());
    shake_prg_generic<S>(keys.data(), iv, tweak, num_keys, num_bytes, reference.data());

    REQUIRE(fast == reference);
}

// Compare one four-way block of the fast path, in an explicitly chosen state
// access mode, against the reference sponge.
template <secpar S> void check_single_block_mode(size_t num_bytes, bool use_raw_state,
                                                 unsigned int salt)
{
    const auto keys = make_keys<S>(4, salt);
    const block128 iv = make_iv(salt);
    const uint32_t tweak = 0x13579bdfu ^ (salt * 0x02020202u);

    std::vector<uint8_t> fast(4 * num_bytes, 0xcd);
    std::vector<uint8_t> reference(4 * num_bytes, 0x37);

    shake_prg_x4_single_block<S>(keys.data(), iv, tweak, num_bytes, fast.data(), use_raw_state);
    shake_prg_generic<S>(keys.data(), iv, tweak, 4, num_bytes, reference.data());

    REQUIRE(fast == reference);
}

// Output lengths around the SHAKE rate boundary, plus the lengths the scheme
// actually uses, plus lengths that are not a multiple of a Keccak lane.
template <secpar S> std::vector<size_t> interesting_output_lengths()
{
    constexpr size_t rate = shake_rate_bytes<S>;
    std::vector<size_t> lengths = {1,          7,          8,          9,
                                   secpar_to_bytes(S),     2 * secpar_to_bytes(S),
                                   3 * secpar_to_bytes(S), rate - 2,   rate - 1};
    return lengths;
}

template <secpar S> void run_all_cases()
{
    constexpr size_t rate = shake_rate_bytes<S>;

    unsigned int salt = 0;
    for (size_t num_bytes : interesting_output_lengths<S>())
    {
        ++salt;
        // The AddBytes/ExtractBytes state access is valid on every back-end and
        // is always checked. Raw interleaved access is only meaningful where the
        // start-up probe accepted the layout; on a back-end that fails the probe
        // raw access would produce different bytes, which is exactly why it is
        // never enabled there.
        check_single_block_mode<S>(num_bytes, false, salt);
        if (keccak_x4_interleaved_lanes)
            check_single_block_mode<S>(num_bytes, true, salt);

        // Exact multiples of four keys and remainders that fall through to the
        // single-key tail loop.
        for (size_t num_keys : {size_t{1}, size_t{3}, size_t{4}, size_t{5}, size_t{8}, size_t{11}})
            check_prg_matches_reference<S>(num_keys, num_bytes, salt);
    }

    // At and above the rate the fast path must not engage; the dispatcher has
    // to reproduce the multi-block sponge exactly.
    for (size_t num_bytes : {rate, rate + 1, rate + 7, 2 * rate, 2 * rate + 3})
    {
        ++salt;
        for (size_t num_keys : {size_t{1}, size_t{4}, size_t{7}})
            check_prg_matches_reference<S>(num_keys, num_bytes, salt);
    }
}

} // namespace

TEST_CASE("Keccak times4 raw state layout probe is self-consistent", "[hash][shake]")
{
    // The probe must be deterministic and must not depend on when it is called.
    REQUIRE(detect_keccak_x4_interleaved_lanes() == keccak_x4_interleaved_lanes);
    REQUIRE(detect_keccak_x4_interleaved_lanes() == keccak_x4_interleaved_lanes);

    // Both conditions have to hold before raw access is taken; report them
    // separately so the selected back-end's behaviour is visible.
    const auto probe = probe_keccak_x4_interleaved_lanes();
    INFO("state size as expected      : " << probe.size_ok);
    INFO("layout before permutation   : " << probe.layout_before_permutation);
    INFO("layout after permutation    : " << probe.layout_after_permutation);
    REQUIRE(probe.raw_access_allowed() == keccak_x4_interleaved_lanes);
    if (keccak_x4_interleaved_lanes)
    {
        REQUIRE(probe.layout_before_permutation);
        REQUIRE(probe.layout_after_permutation);
    }

    // Whatever the probe decided, the single-permutation shortcut itself stays
    // enabled: a rejected layout only changes how the state bytes are moved.
    const auto keys = make_keys<secpar::L1>(4, 99);
    const block128 iv = make_iv(99);
    std::vector<uint8_t> viaimpl(4 * 48, 0), reference(4 * 48, 1);
    shake_prg_impl<secpar::L1>(keys.data(), iv, 7u, 4, 48, viaimpl.data());
    shake_prg_generic<secpar::L1>(keys.data(), iv, 7u, 4, 48, reference.data());
    REQUIRE(viaimpl == reference);

    INFO("raw interleaved state access enabled: " << keccak_x4_interleaved_lanes);
    SUCCEED();
}

TEST_CASE("SHAKE x4 single-block fast path stays engaged for the leaf hash", "[hash][shake]")
{
    // crh_leaf_hash squeezes 3 * secpar_to_bytes(S) bytes per key, which must
    // keep taking the single-permutation path on every back-end, independently
    // of how the raw layout probe decided.
    STATIC_REQUIRE(shake_prg_uses_single_block<secpar::L1>(3 * secpar_to_bytes(secpar::L1)));
    STATIC_REQUIRE(shake_prg_uses_single_block<secpar::L3>(3 * secpar_to_bytes(secpar::L3)));
    STATIC_REQUIRE(shake_prg_uses_single_block<secpar::L5>(3 * secpar_to_bytes(secpar::L5)));

    // And it must not engage once the output no longer fits in one block.
    STATIC_REQUIRE_FALSE(shake_prg_uses_single_block<secpar::L1>(shake_rate_bytes<secpar::L1>));
    STATIC_REQUIRE_FALSE(shake_prg_uses_single_block<secpar::L3>(shake_rate_bytes<secpar::L3>));
    STATIC_REQUIRE_FALSE(shake_prg_uses_single_block<secpar::L5>(shake_rate_bytes<secpar::L5>));
}

TEST_CASE("SHAKE x4 single-block fast path matches the reference sponge (L1)", "[hash][shake]")
{
    run_all_cases<secpar::L1>();
}

TEST_CASE("SHAKE x4 single-block fast path matches the reference sponge (L3)", "[hash][shake]")
{
    run_all_cases<secpar::L3>();
}

TEST_CASE("SHAKE x4 single-block fast path matches the reference sponge (L5)", "[hash][shake]")
{
    run_all_cases<secpar::L5>();
}
