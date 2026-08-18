#include "optimal_encoding.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{

template <typename E, typename Predicate>
bool evaluate_boolean_polynomial(Predicate has_monomial, uint16_t point)
{
    bool value = false;
    for (std::size_t monomial = 0; monomial < E::universe_size; ++monomial)
        if (has_monomial(static_cast<uint16_t>(monomial)) &&
            (monomial & static_cast<std::size_t>(~point)) == 0)
            value = !value;
    return value;
}

template <typename E> bool reconstruction_polynomial(std::size_t source_idx, uint16_t point)
{
    if constexpr (E::eta == 12)
    {
        bool value = false;
        for (std::size_t rank = 0; rank < E::monomial_count; ++rank)
            if (E::get_bit(E::reconstruction_rows[rank], source_idx) &&
                (point & E::monomials[rank]) == E::monomials[rank])
                value = !value;
        return value;
    }
    else
    {
        const uint16_t source = E::points[source_idx];
        if (E::is_inserted(source))
            return E::l_value(source ^ E::u_mask, point);

        bool value = E::l_value(source, point);
        for (uint16_t r = E::x_mask; r != 0; r = static_cast<uint16_t>((r - 1) & E::x_mask))
            if (E::l_value(source, static_cast<uint16_t>(E::u_mask | r)))
                value ^= E::l_value(r, point);
        return value;
    }
}

template <std::size_t Eta> void check_optimal_encoding()
{
    using E = sdsign::optimal_encoding_detail::encoding<Eta>;
    std::size_t point_idx = 0;
    for (std::size_t point = 0; point < E::universe_size; ++point)
    {
        const bool in_set = E::contains(static_cast<uint16_t>(point));
        if (in_set)
        {
            REQUIRE(point_idx < E::domain_size);
            REQUIRE(E::points[point_idx] == point);
            ++point_idx;
        }
        const bool phi0 = evaluate_boolean_polynomial<E>(
            [](uint16_t mask) { return E::phi0(mask); }, static_cast<uint16_t>(point));
        const bool phi1 = evaluate_boolean_polynomial<E>(
            [](uint16_t mask) { return E::phi1(mask); }, static_cast<uint16_t>(point));
        if constexpr (E::membership_count == 2)
        {
            REQUIRE((!phi0 && !phi1) == in_set);
        }
        else
        {
            const bool phi2 = evaluate_boolean_polynomial<E>(
                [](uint16_t mask) { return E::phi2(mask); }, static_cast<uint16_t>(point));
            REQUIRE((!phi0 && !phi1 && !phi2) == in_set);
        }
    }
    REQUIRE(point_idx == E::domain_size);

    for (std::size_t row = 0; row < E::domain_size; ++row)
        for (std::size_t column = 0; column < E::domain_size; ++column)
            REQUIRE(reconstruction_polynomial<E>(column, E::points[row]) == (row == column));
}

struct xor_word
{
    uint64_t data = 0;
    static xor_word set_zero() { return xor_word{0}; }
    xor_word& operator+=(const xor_word& other)
    {
        data ^= other.data;
        return *this;
    }
    bool operator==(const xor_word&) const = default;
};

template <std::size_t Eta, std::size_t ActivePoints> void check_reconstruct_fixed()
{
    using E = sdsign::optimal_encoding_detail::encoding<Eta>;
    std::array<xor_word, E::domain_size> values{};
    uint64_t state = 0x9e3779b97f4a7c15ull + Eta * 0x1000ull + ActivePoints;
    for (auto& v : values)
    {
        state = state * 6364136223846793005ull + 1442695040888963407ull;
        v.data = state ^ (state >> 29);
    }
    std::array<xor_word, E::monomial_count> reference{};
    std::array<xor_word, E::monomial_count> fixed{};
    E::reconstruct_compact(values.data(), ActivePoints, reference.data());
    // Poison the output to make sure every rank is written.
    for (auto& c : fixed)
        c.data = 0xdeadbeefcafef00dull;
    E::template reconstruct_compact_fixed<ActivePoints>(values.data(), fixed.data());
    REQUIRE(fixed == reference);
}

} // namespace

TEST_CASE("optimal RSD encoding eta10 has exact membership and reconstruction",
          "[optimal_encoding][rsd]")
{
    check_optimal_encoding<10>();
}

TEST_CASE("optimal RSD fixed-size reconstruction matches the generic one",
          "[optimal_encoding][rsd]")
{
    check_reconstruct_fixed<10, 384>();
    check_reconstruct_fixed<10, 300>();
    check_reconstruct_fixed<11, 550>();
    check_reconstruct_fixed<11, 560>();
    check_reconstruct_fixed<12, 295>();
    check_reconstruct_fixed<12, 296>();
}
TEST_CASE("optimal RSD encoding eta11 has exact membership and reconstruction",
          "[optimal_encoding][rsd]")
{
    check_optimal_encoding<11>();
}

TEST_CASE("optimal RSD encoding eta12 satisfies the complete implementation specification",
          "[optimal_encoding][rsd][eta12]")
{
    using E = sdsign::optimal_encoding_detail::encoding<12>;
    REQUIRE(E::eta == 12);
    REQUIRE(E::degree == 3);
    REQUIRE(E::monomial_count == 299);
    REQUIRE(E::c1.size() == 145);
    REQUIRE(E::c2.size() == 152);
    REQUIRE(E::c3.size() == 161);
    REQUIRE(E::domain_size == 296);
    REQUIRE(E::pivot_columns.rank == 296);
    REQUIRE(E::coefficient_rows_independent());
    REQUIRE(E::fiber_sizes ==
            std::array<std::size_t, 8>{296, 524, 556, 520, 552, 548, 524, 576});
    for (std::size_t i = 1; i < E::points.size(); ++i)
        REQUIRE(E::points[i - 1] < E::points[i]);
    for (std::size_t i = 1; i < E::monomials.size(); ++i)
        REQUIRE(E::monomials[i - 1] < E::monomials[i]);
    REQUIRE(E::right_inverse_is_valid());
    check_optimal_encoding<12>();
}
