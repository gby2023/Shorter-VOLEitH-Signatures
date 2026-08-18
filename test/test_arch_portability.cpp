#include "aes.hpp"
#include "block.hpp"
#include "gfsmall.hpp"
#include "hash.hpp"
#include "pkp_owf.hpp"
#include "polynomials.hpp"
#include "polynomials_constants.hpp"
#include "rsd_parameters.hpp"
#include "sdsign.hpp"
#include "test.hpp"
#include "transpose.hpp"
#include "transpose_secpar.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace
{
template <typename B> void check_set_low32_lanes()
{
    constexpr uint32_t low = 0x01234567;
    constexpr uint32_t next = 0x89abcdef;
    const B value = B::set_low32(low, next);
    std::array<uint32_t, sizeof(B) / sizeof(uint32_t)> lanes{};
    memcpy(lanes.data(), &value, sizeof(value));

    REQUIRE(lanes[0] == low);
    REQUIRE(lanes[1] == next);
    for (std::size_t i = 2; i < lanes.size(); ++i)
        REQUIRE(lanes[i] == 0);
}

template <secpar S, std::size_t KeyBytes>
void check_aes_vector(const std::array<uint8_t, KeyBytes>& key,
                      const std::array<uint8_t, 16>& plaintext,
                      const std::array<uint8_t, 16>& expected)
{
    static_assert(KeyBytes == secpar_to_bytes(S));
    block_secpar<S> key_block;
    block128 ciphertext;
    aes_round_keys<S> round_keys;
    memcpy(&key_block, key.data(), key.size());
    memcpy(&ciphertext, plaintext.data(), plaintext.size());

    aes_keygen<S>(&round_keys, key_block);
    aes_ecb<S, 1, 1>(&round_keys, &ciphertext);

    std::array<uint8_t, 16> actual{};
    memcpy(actual.data(), &ciphertext, actual.size());
    REQUIRE(actual == expected);
}

uint8_t reduce_gf256(uint64_t value)
{
    constexpr uint64_t modulus = 0x11b;
    for (int bit = 63; bit >= 8; --bit)
        if ((value >> bit) & 1)
            value ^= modulus << (bit - 8);
    return static_cast<uint8_t>(value);
}

template <std::size_t Bits>
using encoded_poly = std::array<uint8_t, Bits / 8>;

template <std::size_t Bits>
encoded_poly<2 * Bits> carryless_multiply(const encoded_poly<Bits>& x,
                                          const encoded_poly<Bits>& y)
{
    encoded_poly<2 * Bits> out{};
    for (std::size_t i = 0; i < Bits; ++i)
    {
        if (((x[i / 8] >> (i % 8)) & 1) == 0)
            continue;
        for (std::size_t j = 0; j < Bits; ++j)
            if ((y[j / 8] >> (j % 8)) & 1)
                out[(i + j) / 8] ^= static_cast<uint8_t>(1U << ((i + j) % 8));
    }
    return out;
}

inline void toggle_bit(std::vector<uint8_t>& value, std::size_t bit)
{
    value[bit / 8] ^= static_cast<uint8_t>(1U << (bit % 8));
}

template <std::size_t Bits>
encoded_poly<Bits> reduce_polynomial(const encoded_poly<2 * Bits>& product, uint32_t modulus)
{
    std::vector<uint8_t> value(product.begin(), product.end());
    for (std::size_t degree = 2 * Bits - 1; degree-- > Bits;)
    {
        if (((value[degree / 8] >> (degree % 8)) & 1) == 0)
            continue;
        toggle_bit(value, degree);
        const std::size_t offset = degree - Bits;
        for (std::size_t bit = 0; bit < 32; ++bit)
            if ((modulus >> bit) & 1)
                toggle_bit(value, offset + bit);
    }

    encoded_poly<Bits> out{};
    memcpy(out.data(), value.data(), out.size());
    return out;
}

template <std::size_t Bits> void check_polynomial_backend(uint32_t modulus)
{
    encoded_poly<Bits> x_bytes{};
    encoded_poly<Bits> y_bytes{};
    for (std::size_t i = 0; i < x_bytes.size(); ++i)
    {
        x_bytes[i] = static_cast<uint8_t>(0x31U + 29U * i);
        y_bytes[i] = static_cast<uint8_t>(0xa7U + 17U * i);
    }

    const auto x = poly<Bits>::load(x_bytes.data());
    const auto y = poly<Bits>::load(y_bytes.data());
    const auto product = x * y;
    const auto expected_product = carryless_multiply<Bits>(x_bytes, y_bytes);
    encoded_poly<2 * Bits> actual_product{};
    product.store(actual_product.data());
    REQUIRE(actual_product == expected_product);

    const auto reduced = product.template reduce_to<Bits>();
    const auto expected_reduced = reduce_polynomial<Bits>(expected_product, modulus);
    encoded_poly<Bits> actual_reduced{};
    reduced.store(actual_reduced.data());
    REQUIRE(actual_reduced == expected_reduced);
}

template <secpar S> void check_transpose_secpar()
{
    constexpr std::size_t bits = secpar_to_bits(S);
    constexpr std::size_t rows = TRANSPOSE_BITS_ROWS;
    constexpr std::size_t stride = rows / 8;
    std::vector<uint8_t> input(bits * stride);
    std::vector<uint8_t> expected(input.size(), 0);
    std::vector<uint8_t> actual(input.size(), 0);

    for (std::size_t i = 0; i < input.size(); ++i)
        input[i] = static_cast<uint8_t>(0x5bU + 37U * i);

    for (std::size_t row = 0; row < rows; ++row)
        for (std::size_t col = 0; col < bits; ++col)
            expected[(row * bits + col) / 8] |=
                static_cast<uint8_t>(((input[(col * rows + row) / 8] >> (row % 8)) & 1)
                                     << (col % 8));

    transpose_secpar<S>(input.data(), actual.data(), stride, rows);
    REQUIRE(actual == expected);
}

template <typename P> std::array<uint8_t, 32> deterministic_signature_digest()
{
    std::array<uint8_t, SDSIGN_PACKED_PUBLIC_KEY_BYTES<P>> public_key{};
    std::array<uint8_t, SDSIGN_SECRET_KEY_BYTES<P>> secret_key{};
    std::array<uint8_t, SDSIGN_SIGNATURE_BYTES<P>> signature{};
    std::array<uint8_t, SDSIGN_KEYGEN_RANDOM_SEED_BYTES<P>> keygen_seed{};
    std::array<uint8_t, P::secpar_bytes> sign_seed{};
    constexpr std::array<uint8_t, 17> message = {
        'a', 'r', 'c', 'h', '-', 'p', 'o', 'r', 't', 'a', 'b', 'i', 'l', 'i', 't', 'y', 0};

    for (std::size_t i = 0; i < keygen_seed.size(); ++i)
        keygen_seed[i] = static_cast<uint8_t>(0x41U + 23U * i);
    for (std::size_t i = 0; i < sign_seed.size(); ++i)
        sign_seed[i] = static_cast<uint8_t>(0xb7U + 11U * i);

    REQUIRE(sdsign_keygen<P>(public_key.data(), secret_key.data(), keygen_seed.data(),
                             keygen_seed.size()));
    REQUIRE(sdsign_sign<P>(signature.data(), message.data(), message.size(), secret_key.data(),
                           sign_seed.data(), sign_seed.size()));
    REQUIRE(sdsign_verify<P>(signature.data(), message.data(), message.size(), public_key.data()));

    hash_state hasher;
    std::array<uint8_t, 32> digest{};
    REQUIRE(hasher.init(secpar::L5) == 0);
    REQUIRE(hasher.update(public_key.data(), public_key.size()) == 0);
    REQUIRE(hasher.update(secret_key.data(), secret_key.size()) == 0);
    REQUIRE(hasher.update(signature.data(), signature.size()) == 0);
    REQUIRE(hasher.finalize(digest.data(), digest.size()) == 0);
    return digest;
}

template <typename P>
void check_deterministic_signature_digest(const std::array<uint8_t, 32>& expected)
{
    const auto actual = deterministic_signature_digest<P>();
    INFO("actual digest: " << actual);
    CHECK(actual == expected);
}
} // namespace

TEST_CASE("block lane layout is architecture independent", "[arch][block]")
{
    check_set_low32_lanes<block128>();
    check_set_low32_lanes<block192>();
    check_set_low32_lanes<block256>();
    check_set_low32_lanes<block384>();
}

TEST_CASE("AES matches FIPS-197 vectors", "[arch][aes][kat]")
{
    constexpr std::array<uint8_t, 16> plaintext = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    constexpr std::array<uint8_t, 16> key128 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    constexpr std::array<uint8_t, 24> key192 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    constexpr std::array<uint8_t, 32> key256 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    constexpr std::array<uint8_t, 16> ciphertext128 = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    constexpr std::array<uint8_t, 16> ciphertext192 = {
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
        0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91};
    constexpr std::array<uint8_t, 16> ciphertext256 = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};

    check_aes_vector<secpar::L1>(key128, plaintext, ciphertext128);
    check_aes_vector<secpar::L3>(key192, plaintext, ciphertext192);
    check_aes_vector<secpar::L5>(key256, plaintext, ciphertext256);
}

TEST_CASE("GF(256) helpers match known and scalar vectors", "[arch][gfsmall][kat]")
{
    constexpr std::array<uint8_t, 16> subfield = {
        0x00, 0x01, 0x0d, 0x51, 0xb0, 0xb1, 0xbc, 0xed,
        0x5d, 0xec, 0x50, 0xbd, 0xe0, 0x0c, 0x5c, 0xe1};
    constexpr std::array<uint8_t, 16> compressed = {
        0x00, 0x01, 0x09, 0x03, 0x04, 0x05, 0x0c, 0x0f,
        0x0b, 0x0e, 0x02, 0x0d, 0x06, 0x08, 0x0a, 0x07};
    constexpr std::array<uint8_t, 16> invnorm = {
        0x00, 0x01, 0xbd, 0x0d, 0xbc, 0x51, 0xe0, 0xb0,
        0x01, 0xb1, 0x0c, 0xe1, 0xed, 0x5c, 0x5c, 0xb0};

    for (std::size_t i = 0; i < subfield.size(); ++i)
    {
        REQUIRE(gf256_compress_gf16_subfield(subfield[i]) == compressed[i]);
        REQUIRE(gf256_gf16_invnorm(static_cast<uint8_t>(i)) == invnorm[i]);
    }

    block128 packed_subfield;
    memcpy(&packed_subfield, subfield.data(), subfield.size());
    block128 packed_compressed;
#if defined(__AVX2__)
    packed_compressed = {gf256_batch_compress_gf16_subfield(packed_subfield.data)};
#elif defined(__aarch64__)
    packed_compressed = gf256_batch_compress_gf16_subfield(packed_subfield);
#endif
    REQUIRE(memcmp(&packed_compressed, compressed.data(), compressed.size()) == 0);

    constexpr std::array<uint64_t, 8> polynomials = {
        0, 1, 0x42, 0x99bd36c605dfb663ULL, 0xe7f5621d1b3e6f91ULL,
        0x7b8a9538f02b4eadULL, 0x7099f50c4c2f951fULL, 0xcc4c399e4bc43dc5ULL};
    for (uint64_t polynomial : polynomials)
    {
        const block128 reduced = gf256_barret_reduce_64(block128::set_low64(polynomial));
        uint8_t actual;
        memcpy(&actual, &reduced, sizeof(actual));
        REQUIRE(actual == reduce_gf256(polynomial));
    }
}

TEST_CASE("polynomial multiplication and reduction match scalar GF(2)", "[arch][polynomial]")
{
    check_polynomial_backend<64>(gf64_modulus);
    check_polynomial_backend<128>(gf128_modulus);
    check_polynomial_backend<192>(gf192_modulus);
    check_polynomial_backend<256>(gf256_modulus);
}

TEST_CASE("transpose primitives have stable lane order", "[arch][transpose][kat]")
{
    constexpr std::array<uint32_t, 16> input = {
        0x00000000, 0x11111111, 0x22222222, 0x33333333,
        0x44444444, 0x55555555, 0x66666666, 0x77777777,
        0x88888888, 0x99999999, 0xaaaaaaaa, 0xbbbbbbbb,
        0xcccccccc, 0xdddddddd, 0xeeeeeeee, 0xffffffff};
    constexpr std::array<uint32_t, 16> expected = {
        0x00000000, 0x44444444, 0x88888888, 0xcccccccc,
        0x11111111, 0x55555555, 0x99999999, 0xdddddddd,
        0x22222222, 0x66666666, 0xaaaaaaaa, 0xeeeeeeee,
        0x33333333, 0x77777777, 0xbbbbbbbb, 0xffffffff};
    std::array<block128, 4> blocks{};
    std::array<block128, 4> transposed{};
    std::array<uint32_t, 16> actual{};
    memcpy(blocks.data(), input.data(), sizeof(input));
    transpose4x4_32(transposed.data(), blocks.data());
    memcpy(actual.data(), transposed.data(), sizeof(actual));
    REQUIRE(actual == expected);

    check_transpose_secpar<secpar::L1>();
    check_transpose_secpar<secpar::L3>();
    check_transpose_secpar<secpar::L5>();
}

TEST_CASE("deterministic signatures are architecture independent", "[arch][signature][kat]")
{
    constexpr std::array<uint8_t, 32> rsd128 = {
        0xb6, 0xc5, 0x85, 0x74, 0x6e, 0x5b, 0x5d, 0xb4, 0x4f, 0x25, 0xa2,
        0xeb, 0x93, 0xcc, 0xe0, 0x7d, 0xab, 0x88, 0x69, 0x0b, 0x36, 0xb7,
        0xa0, 0x5d, 0xff, 0xbd, 0xe3, 0x5c, 0x04, 0x45, 0x32, 0x61};
    constexpr std::array<uint8_t, 32> rsd192 = {
        0xb9, 0xdb, 0x5f, 0xcf, 0x20, 0xdd, 0xa7, 0x12, 0x1d, 0x56, 0x65,
        0x20, 0x23, 0x83, 0x32, 0x91, 0xcc, 0x5b, 0xc0, 0x64, 0x3b, 0xea,
        0xf5, 0xed, 0xf5, 0x61, 0x17, 0x4d, 0xa1, 0xb7, 0x3b, 0xab};
    constexpr std::array<uint8_t, 32> rsd128f = {
        0xe9, 0xe3, 0xdd, 0x6d, 0x2f, 0x17, 0x33, 0x04, 0xd0, 0xd2, 0x1e,
        0x9c, 0x5b, 0x50, 0x85, 0xa3, 0xfd, 0x00, 0xdf, 0x44, 0x37, 0x5a,
        0x94, 0xcd, 0x61, 0x68, 0x37, 0x10, 0x62, 0xda, 0xcd, 0x80};
    constexpr std::array<uint8_t, 32> rsd192f = {
        0x2e, 0xe7, 0x81, 0x31, 0xb3, 0x84, 0x4a, 0x95, 0x7b, 0x38, 0x93,
        0xb8, 0x8a, 0xed, 0xbd, 0xc1, 0x83, 0xeb, 0x8d, 0x43, 0x81, 0xc6,
        0x57, 0x60, 0xa8, 0xf1, 0xca, 0xb3, 0xb3, 0x95, 0x3d, 0xf2};
    constexpr std::array<uint8_t, 32> rsd256 = {
        0xe5, 0x53, 0x5b, 0xda, 0x9a, 0xb1, 0x05, 0xc7, 0x41, 0x6c, 0x53,
        0x15, 0x8b, 0x94, 0x7a, 0x1e, 0xd7, 0x9f, 0x13, 0x2b, 0x00, 0x60,
        0x7b, 0xd9, 0x64, 0xb8, 0x3c, 0x1d, 0xa2, 0x42, 0x9b, 0xf7};
    constexpr std::array<uint8_t, 32> pkp128 = {
        0x0c, 0x17, 0x58, 0xa5, 0x4f, 0x8f, 0xed, 0x09, 0x39, 0x90, 0x26,
        0xa1, 0x61, 0x70, 0xd2, 0xdb, 0x44, 0xf6, 0xb8, 0x61, 0x5a, 0x5c,
        0x75, 0xcf, 0x85, 0x03, 0x69, 0x17, 0x68, 0xb2, 0xe3, 0x8d};
    constexpr std::array<uint8_t, 32> rsd256f = {
        0x6f, 0x5b, 0xef, 0xf1, 0x31, 0xde, 0xa3, 0x84, 0xf7, 0x73, 0x1b,
        0x74, 0x29, 0xd7, 0x31, 0x5d, 0x60, 0x2d, 0x87, 0x39, 0x7e, 0x5a,
        0x9e, 0x15, 0xd4, 0x89, 0x53, 0x5c, 0xd9, 0xa8, 0x68, 0x9d};
    constexpr std::array<uint8_t, 32> pkp128f = {
        0xc5, 0xd6, 0x41, 0x20, 0x23, 0x58, 0x40, 0x76, 0x36, 0x31, 0x47,
        0xeb, 0xa9, 0x00, 0x10, 0x86, 0x52, 0xe2, 0xcd, 0x54, 0x39, 0xf4,
        0x8c, 0x16, 0xcc, 0x12, 0x4f, 0x8e, 0x1a, 0x42, 0x0f, 0x5a};
    constexpr std::array<uint8_t, 32> pkp192 = {
        0x92, 0x4d, 0xc0, 0xb3, 0xfd, 0xdd, 0x4f, 0x37, 0xa4, 0x43, 0x04,
        0x5e, 0x00, 0x1c, 0xda, 0x72, 0xcc, 0x4a, 0x06, 0xa0, 0x2c, 0x4a,
        0xf6, 0xda, 0xa3, 0x48, 0x4e, 0x9c, 0xc9, 0x58, 0xb8, 0x4f};
    constexpr std::array<uint8_t, 32> pkp256 = {
        0x4b, 0x48, 0x74, 0x93, 0x43, 0x4e, 0x21, 0x37, 0x80, 0x0f, 0x20,
        0x5a, 0xaa, 0x65, 0x57, 0x3b, 0xfe, 0xfa, 0x52, 0xb4, 0x10, 0x24,
        0x4a, 0x00, 0x94, 0x9e, 0x41, 0xbd, 0x08, 0xf2, 0x29, 0x7a};
    constexpr std::array<uint8_t, 32> pkp192f = {
        0x01, 0xfa, 0xc7, 0x36, 0x63, 0xa3, 0x2f, 0xe2, 0xd2, 0xb5, 0x1c,
        0x98, 0x33, 0x9f, 0x64, 0xfc, 0x23, 0x69, 0xf8, 0x5b, 0x75, 0x8b,
        0x17, 0xb5, 0x4c, 0xcc, 0x68, 0xd1, 0x21, 0x08, 0xcf, 0x28};
    constexpr std::array<uint8_t, 32> pkp256f = {
        0xeb, 0xb6, 0x44, 0xa0, 0x7a, 0x73, 0x6a, 0x0f, 0xdc, 0xf9, 0xa8,
        0x3b, 0x7a, 0x8e, 0x8f, 0x39, 0x5f, 0x74, 0xa1, 0xe6, 0xff, 0x43,
        0xd8, 0x16, 0x7b, 0xd4, 0x17, 0xe1, 0x5c, 0x99, 0x60, 0xd6};

    check_deterministic_signature_digest<sdsign_128_s>(rsd128);
    check_deterministic_signature_digest<sdsign_128_f>(rsd128f);
    check_deterministic_signature_digest<sdsign_192_s>(rsd192);
    check_deterministic_signature_digest<sdsign_192_f>(rsd192f);
    (void)rsd256;
    (void)rsd256f;
    check_deterministic_signature_digest<pkp_128_s>(pkp128);
    check_deterministic_signature_digest<pkp_128_f>(pkp128f);
    check_deterministic_signature_digest<pkp_192_s>(pkp192);
    check_deterministic_signature_digest<pkp_192_f>(pkp192f);
    check_deterministic_signature_digest<pkp_256_s>(pkp256);
    check_deterministic_signature_digest<pkp_256_f>(pkp256f);
}
