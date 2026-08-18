#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <utility>
#include <string>
#include <vector>

#include "rsd_parameters.hpp"
#include "profile.hpp"
#include "sdsign_test_helpers.hpp"

namespace
{

struct stage_info
{
    size_t index;
    const char* name;
    const char* path;
};

const stage_info sign_stages[] = {
    {sdsign::profile::SIGN_MU, "sign: mu = H(pk,msg)", "single"},
    {sdsign::profile::SIGN_SEED_IV, "sign: seed/iv derivation", "single"},
    {sdsign::profile::SIGN_VEC_COMMIT, "sign: bavc commit", "x8-heavy"},
    {sdsign::profile::SIGN_HASH_LEAVES, "sign: hash hashed_leaves", "x8 + single-final"},
    {sdsign::profile::SIGN_VOLE_SENDER, "sign: vole sender", "non-XOF"},
    {sdsign::profile::SIGN_CHAL1, "sign: chal1", "single"},
    {sdsign::profile::SIGN_VOLE_CHECK_CHAL2, "sign: vole_check + chal2", "single + non-XOF"},
    {sdsign::profile::SIGN_QS_OWF_PROVE, "sign: QS/OWF/prove", "non-XOF"},
    {sdsign::profile::SIGN_GRIND_OPEN, "sign: grind/open", "x8"},
};

const stage_info verify_stages[] = {
    {sdsign::profile::VERIFY_MU_IV, "verify: mu + iv", "single"},
    {sdsign::profile::VERIFY_VEC_VERIFY, "verify: bavc verify", "x8-heavy"},
    {sdsign::profile::VERIFY_HASH_LEAVES, "verify: hash hashed_leaves", "x8 + single-final"},
    {sdsign::profile::VERIFY_VOLE_RECEIVER, "verify: vole receiver", "non-XOF"},
    {sdsign::profile::VERIFY_CHAL1, "verify: chal1", "single"},
    {sdsign::profile::VERIFY_VOLE_CHECK_CHAL2, "verify: vole_check + chal2", "single + non-XOF"},
    {sdsign::profile::VERIFY_QS_OWF_VERIFY, "verify: QS/OWF/verify", "non-XOF"},
    {sdsign::profile::VERIFY_DELTA_CHECK, "verify: delta check", "single"},
};

const stage_info internal_stages[] = {
    {sdsign::profile::BAVC_COMMIT_ROOTS, "bavc commit: expand roots", "vector_com.inc"},
    {sdsign::profile::BAVC_COMMIT_TREE, "bavc commit: expand tree", "vector_com.inc"},
    {sdsign::profile::BAVC_COMMIT_LEAVES, "bavc commit: write leaves", "vector_com.inc"},
    {sdsign::profile::BAVC_VERIFY_PARSE_OPENING, "bavc verify: parse opening", "vector_com.inc"},
    {sdsign::profile::BAVC_VERIFY_ROOTS, "bavc verify: expand roots", "vector_com.inc"},
    {sdsign::profile::BAVC_VERIFY_TREE, "bavc verify: expand tree", "vector_com.inc"},
    {sdsign::profile::BAVC_VERIFY_LEAVES, "bavc verify: write leaves", "vector_com.inc"},
    {sdsign::profile::CRH_LEAF_HASH_SHAKE, "crh leaf hash: SHAKE x4", "vector_com.inc"},
    {sdsign::profile::OWF_FOLD_H_ROWS, "owf: fold H rows", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLD_H_EXPAND, "owf: fold H PRG expand", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLD_H_ASSEMBLE_DOT, "owf: fold H assemble+dot", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLD_PUBLIC_Y, "owf: fold public y", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_LOAD_BLOCK_CACHES, "owf: load block caches", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_BLOCK_CONSTRAINTS, "owf: emit constraints", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_SUBVECTOR_TOTAL, "owf: subvector total", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_PADDED_H_SUBVECTOR, "owf: padded H subvector", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLDED_IP_STAGE0, "owf: folded IP stage0", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLDED_IP_REST, "owf: folded IP rest", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FOLDED_CONSTRAINT_ACCUMULATE, "owf: folded constraint accum", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_ZERO, "ball stage0: zero/init", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_SINGLE, "ball stage0: single loop", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_PAIR, "ball stage0: pair loop", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE, "ball stage0: triple loop", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_COEFFS, "ball stage0: coeff zeta", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_PAIR_REDUCE, "ball stage0: pair reduce", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_SINGLE_REDUCE, "ball stage0: single reduce", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE_COEFF, "ball triple: coeff build", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE_MUL, "ball triple: coeff*t3", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE_PAIR_MIX, "ball triple: pair mix", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE_SINGLE_MIX, "ball triple: single mix", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_BALL_STAGE0_TRIPLE_OUT3, "ball triple: out3", "sd_owf_proof.inc"},
    {sdsign::profile::SIGN_QS_PREP, "sign: QS prep", "sign.cpp"},
    {sdsign::profile::SIGN_QS_ALLOC, "sign: QS alloc", "sign.cpp"},
    {sdsign::profile::SIGN_QS_STATE_INIT, "sign: QS state init", "sign.cpp"},
    {sdsign::profile::SIGN_OWF_CONSTRAINTS_TOTAL, "sign: OWF constraints total", "sign.cpp"},
    {sdsign::profile::SIGN_QS_PROVE, "sign: QS prove/check", "sign.cpp"},
    {sdsign::profile::SIGN_QS_FREE, "sign: QS free", "sign.cpp"},
    {sdsign::profile::OWF_REST_STATE_COPY, "owf: rest state copy", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_FINAL_FOLDED_CONSTRAINT, "owf: final folded constraint", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_PADDING_CONSTRAINTS, "owf: padding constraints", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_LOAD_BLOCK0, "owf: load block0", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_LOAD_BLOCK1, "owf: load block1", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_LOAD_BLOCK2, "owf: load block2", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_LOAD_BLOCK3, "owf: load block3", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_BLOCK0, "owf: emit block0", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_BLOCK1, "owf: emit block1", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_BLOCK2, "owf: emit block2", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_BLOCK3, "owf: emit block3", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_PROVER_COEFF_BUILD, "owf: emit prover coeff build", "sd_owf_proof.inc"},
    {sdsign::profile::OWF_EMIT_PROVER_ADD_CONSTRAINT, "owf: emit prover add constraint", "quicksilver.hpp"},
    {sdsign::profile::PKP_PUBLIC_PRECOMPUTE, "pkp: public precompute", "sd_owf_proof.inc"},
    {sdsign::profile::PKP_RECONSTRUCT, "pkp: reconstruct elementary vector", "sd_owf_proof.inc"},
    {sdsign::profile::PKP_DISTRIBUTE, "pkp: distribute H constraints", "sd_owf_proof.inc"},
    {sdsign::profile::PKP_EMIT_CONSTRAINTS, "pkp: emit hashed constraints", "sd_owf_proof.inc"},
    {sdsign::profile::VERIFY_QS_PREP, "verify: QS prep", "verify.cpp"},
    {sdsign::profile::VERIFY_QS_VERIFY, "verify: QS verify/check", "verify.cpp"},
};

uint64_t now_ns()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

void configure_profile_stages_from_env()
{
    sdsign::profile::set_all_stages_enabled(true);
    const char* raw = std::getenv("SDSIGN_PROFILE_STAGES");
    if (raw == nullptr || raw[0] == '\0')
        return;

    sdsign::profile::set_all_stages_enabled(false);
    const char* cursor = raw;
    while (*cursor != '\0')
    {
        while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
            ++cursor;
        if (*cursor == '\0')
            break;

        char* end = nullptr;
        unsigned long first = std::strtoul(cursor, &end, 10);
        if (end == cursor)
            break;
        unsigned long last = first;
        if (*end == '-')
        {
            cursor = end + 1;
            last = std::strtoul(cursor, &end, 10);
        }
        if (last < first)
            std::swap(first, last);
        for (unsigned long stage = first;
             stage <= last && stage < sdsign::profile::STAGE_COUNT; ++stage)
            sdsign::profile::set_stage_enabled(stage, true);
        cursor = end;
    }
}

bool get_bit_lsb_first(const uint8_t* data, size_t bit)
{
    return ((data[bit / 8] >> (bit % 8)) & 1u) != 0;
}

size_t choose_runtime(size_t n, size_t r)
{
    if (r > n)
        return 0;
    if (r == 0 || r == n)
        return 1;
    const size_t k = (r < n - r) ? r : n - r;
    size_t out = 1;
    for (size_t i = 1; i <= k; ++i)
        out = (out * (n - k + i)) / i;
    return out;
}

size_t ball_count_runtime(size_t n, size_t r)
{
    size_t out = 0;
    for (size_t w = 0; w <= r; ++w)
        out += choose_runtime(n, w);
    return out;
}

size_t subset_rank_runtime(size_t n, size_t w, size_t mask)
{
    size_t rank = 0;
    size_t left = w;
    for (size_t pos = 0; pos < n; ++pos)
    {
        if (left == 0)
            break;
        const size_t skip_count = choose_runtime(n - pos - 1, left);
        if (((mask >> pos) & 1u) != 0)
        {
            rank += skip_count;
            --left;
        }
    }
    return rank;
}

size_t ball_rank_runtime(size_t n, size_t r, size_t mask)
{
    const size_t w = static_cast<size_t>(__builtin_popcountll(mask));
    size_t rank = 0;
    for (size_t t = 0; t < w; ++t)
        rank += choose_runtime(n, t);
    if (w > r)
        return static_cast<size_t>(-1);
    return rank + subset_rank_runtime(n, w, mask);
}

template <typename P> void print_witness_index_check(const uint8_t* sk)
{
    if constexpr (P::elementary_encoding_v != sdsign::elementary_encoding::hamming_ball)
    {
        (void)sk;
    }
    else
    {
        const uint8_t* witness =
            sk + P::packed_public_key_bytes + P::secret_seed_bytes;
        size_t invalid = 0;
        size_t max_idx = 0;
        for (size_t row = 0; row < P::witness_rows; ++row)
        {
            size_t idx = 0;
            size_t stride = 1;
            for (size_t rev = 0; rev < P::num_var_blocks; ++rev)
            {
                const size_t b = P::num_var_blocks - 1 - rev;
                const size_t block_off = row * P::input_reduced_bits +
                                         [&]
                {
                    size_t off = 0;
                    for (size_t j = 0; j < b; ++j)
                        off += P::block_sizes[j];
                    return off;
                }();
                size_t mask = 0;
                for (size_t bit = 0; bit < P::block_sizes[b]; ++bit)
                    if (get_bit_lsb_first(witness, block_off + bit))
                        mask |= size_t{1} << bit;
                idx += ball_rank_runtime(P::block_sizes[b], P::block_wts[b], mask) * stride;
                stride *= ball_count_runtime(P::block_sizes[b], P::block_wts[b]);
            }
            if (idx >= P::elementary_vector_len)
                ++invalid;
            if (idx > max_idx)
                max_idx = idx;
        }
        std::fprintf(stderr, "witness index check: max=%zu invalid=%zu active_len=%zu\n",
                     max_idx, invalid, P::elementary_vector_len);
    }
}

void print_table(const char* title, const stage_info* stages, size_t stage_count,
                 const std::array<uint64_t, sdsign::profile::STAGE_COUNT>& values,
                 double total_us, size_t rounds)
{
    std::printf("\n%s, rounds=%zu, total=%.2f us/op\n", title, rounds, total_us);
    std::puts("| segment | us/op | pct | path |");
    std::puts("|---------|------:|----:|------|");
    for (size_t i = 0; i < stage_count; ++i)
    {
        const auto& stage = stages[i];
        const double us = static_cast<double>(values[stage.index]) / (1000.0 * rounds);
        const double pct = total_us > 0.0 ? 100.0 * us / total_us : 0.0;
        if (us > 0.01)
            std::printf("| %-31s | %7.2f | %5.1f | %s |\n", stage.name, us, pct, stage.path);
    }
}

template <typename P> int run_profile(const char* label, size_t rounds)
{
    const std::string message = "SDSign signature scheme";
    std::array<uint8_t, sdsign::test_helpers::sk_bytes<P>> sk{};
    std::array<uint8_t, sdsign::test_helpers::pk_bytes<P>> pk{};
    std::vector<uint8_t> signature(sdsign::test_helpers::sig_bytes<P>);
    std::size_t keygen_counter = 1;
    std::size_t sign_counter = 1;

    if (sdsign::test_helpers::keygen<P>(pk.data(), sk.data(), keygen_counter) != 0)
    {
        std::fprintf(stderr, "profile setup failed: keygen\n");
        return 1;
    }

    if (sdsign::test_helpers::sign<P>(signature.data(),
                                reinterpret_cast<const uint8_t*>(message.data()), message.size(),
                                sk.data(), sign_counter) != 0)
    {
        std::fprintf(stderr, "profile setup failed: sign\n");
        return 1;
    }

    bool setup_verify_ok = true;
    if (sdsign::test_helpers::verify<P>(signature.data(),
                                  reinterpret_cast<const uint8_t*>(message.data()), message.size(),
                                  pk.data()) != 0)
    {
        std::fprintf(stderr, "profile setup failed: verify\n");
        print_witness_index_check<P>(sk.data());
        setup_verify_ok = false;
    }

    configure_profile_stages_from_env();
    sdsign::profile::reset();
    sdsign::profile::set_enabled(true);
    uint64_t start = now_ns();
    for (size_t i = 0; i < rounds; ++i)
    {
        if (sdsign::test_helpers::sign<P>(signature.data(),
                                    reinterpret_cast<const uint8_t*>(message.data()),
                                    message.size(), sk.data(), sign_counter) != 0)
        {
            std::fprintf(stderr, "profile loop failed: sign round %zu\n", i);
            return 1;
        }
    }
    uint64_t stop = now_ns();
    sdsign::profile::set_enabled(false);
    const auto sign_values = sdsign::profile::snapshot();
    const double sign_total_us = static_cast<double>(stop - start) / (1000.0 * rounds);

    volatile unsigned char sink = 0;
    for (const auto b : signature)
        sink ^= b;

    std::array<uint64_t, sdsign::profile::STAGE_COUNT> verify_values{};
    double verify_total_us = 0.0;
    if (setup_verify_ok)
    {
        configure_profile_stages_from_env();
        sdsign::profile::reset();
        sdsign::profile::set_enabled(true);
        start = now_ns();
        for (size_t i = 0; i < rounds; ++i)
        {
            if (sdsign::test_helpers::verify<P>(signature.data(),
                                          reinterpret_cast<const uint8_t*>(message.data()),
                                          message.size(), pk.data()) != 0)
            {
                std::fprintf(stderr, "profile loop failed: verify round %zu\n", i);
                return 1;
            }
        }
        stop = now_ns();
        sdsign::profile::set_enabled(false);
        verify_values = sdsign::profile::snapshot();
        verify_total_us = static_cast<double>(stop - start) / (1000.0 * rounds);
    }

    for (const auto b : message)
        sink ^= static_cast<unsigned char>(b);
    (void)sink;

    std::printf("\nSDSign %s segmented profile\n", label);
    print_table("sign", sign_stages, sizeof(sign_stages) / sizeof(sign_stages[0]), sign_values,
                sign_total_us, rounds);
    print_table("sign internals", internal_stages, sizeof(internal_stages) / sizeof(internal_stages[0]),
                sign_values, sign_total_us, rounds);
    if (setup_verify_ok)
    {
        print_table("verify", verify_stages, sizeof(verify_stages) / sizeof(verify_stages[0]),
                    verify_values, verify_total_us, rounds);
        print_table("verify internals", internal_stages,
                    sizeof(internal_stages) / sizeof(internal_stages[0]), verify_values,
                    verify_total_us, rounds);
    }
    else
    {
        std::puts("\nverify skipped: setup signature did not verify");
    }
    return 0;
}

size_t parse_rounds(const char* raw)
{
    char* end = nullptr;
    const unsigned long value = std::strtoul(raw, &end, 10);
    if (end == raw || *end != '\0' || value == 0)
    {
        std::fprintf(stderr, "invalid rounds: %s\n", raw);
        std::exit(2);
    }
    return value;
}

int dispatch(int argc, char** argv)
{
    if (argc < 3 || argc > 7)
    {
        std::fprintf(stderr,
                     "usage: %s <128|192|256> <s|f> [p0|p1|pkp] [set0|set1] [rounds] [leading|cst]\n",
                     argv[0]);
        return 2;
    }

    const std::string sec = argv[1];
    const std::string variant = argv[2];
    std::string param_set = "p0";
    size_t arg_idx = 3;
    if (arg_idx < static_cast<size_t>(argc))
    {
        const std::string maybe_param = argv[arg_idx];
        if (maybe_param == "p0" || maybe_param == "p1" || maybe_param == "pkp")
        {
            param_set = maybe_param;
            ++arg_idx;
        }
    }
    std::string proof_set = "set1";
    if (arg_idx < static_cast<size_t>(argc))
    {
        const std::string maybe_set = argv[arg_idx];
        if (maybe_set == "set0" || maybe_set == "set1")
        {
            proof_set = maybe_set;
            ++arg_idx;
        }
    }
    const size_t rounds =
        (arg_idx < static_cast<size_t>(argc)) ? parse_rounds(argv[arg_idx++]) : 20;
    const std::string term =
        (arg_idx < static_cast<size_t>(argc)) ? std::string(argv[arg_idx++]) : "leading";
    if (arg_idx != static_cast<size_t>(argc))
    {
        std::fprintf(stderr, "too many arguments\n");
        return 2;
    }

    if (term == "cst" || term == "constant")
    {
#if defined(SDSIGN_ENABLE_CST_PROFILE)
        if (sec == "128" && variant == "s" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_128_s_param_term<
                0, sdsign::quicksilver_term::constant>>("128 s cst", rounds);
        if (sec == "128" && variant == "f" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_128_f_param_term<
                0, sdsign::quicksilver_term::constant>>("128 f cst", rounds);
        std::fprintf(stderr, "cst profile is currently instantiated for 128 p0 s/f only\n");
        return 2;
#else
        std::fprintf(stderr, "cst profile is disabled; rebuild with SDSIGN_ENABLE_CST_PROFILE\n");
        return 2;
#endif
    }
    if (term != "leading")
    {
        std::fprintf(stderr, "invalid term: %s (use leading|cst)\n", term.c_str());
        return 2;
    }

    if (param_set == "pkp")
    {
        if (sec == "128" && variant == "s")
            return run_profile<sdsign::pkp_128_s>("PKP 128 s", rounds);
        if (sec == "128" && variant == "f")
            return run_profile<sdsign::pkp_128_f>("PKP 128 f", rounds);
        if (sec == "192" && variant == "s")
            return run_profile<sdsign::pkp_192_s>("PKP 192 s", rounds);
        if (sec == "192" && variant == "f")
            return run_profile<sdsign::pkp_192_f>("PKP 192 f", rounds);
        if (sec == "256" && variant == "s")
            return run_profile<sdsign::pkp_256_s>("PKP 256 s", rounds);
        if (sec == "256" && variant == "f")
            return run_profile<sdsign::pkp_256_f>("PKP 256 f", rounds);
        std::fprintf(stderr, "invalid PKP profile arguments: sec=%s variant=%s\n",
                     sec.c_str(), variant.c_str());
        return 2;
    }

    if (proof_set == "set1")
    {
        if (sec == "128" && variant == "s" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L1, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 0>>("128 s p0 set1", rounds);
        if (sec == "128" && variant == "f" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L1, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 0>>("128 f p0 set1", rounds);
        if (sec == "128" && variant == "s" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L1, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 1>>("128 s p1 set1", rounds);
        if (sec == "128" && variant == "f" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L1, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 1>>("128 f p1 set1", rounds);
        if (sec == "192" && variant == "s" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L3, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 0>>("192 s p0 set1", rounds);
        if (sec == "192" && variant == "f" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L3, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 0>>("192 f p0 set1", rounds);
        if (sec == "192" && variant == "s" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L3, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 1>>("192 s p1 set1", rounds);
        if (sec == "192" && variant == "f" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L3, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 1>>("192 f p1 set1", rounds);
        if (sec == "256" && variant == "s" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L5, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 0>>("256 s p0 set1", rounds);
        if (sec == "256" && variant == "f" && param_set == "p0")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L5, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 0>>("256 f p0 set1", rounds);
        if (sec == "256" && variant == "s" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L5, sdsign::proof_system_variant::s,
                sdsign::proof_system_set::set1, 1>>("256 s p1 set1", rounds);
        if (sec == "256" && variant == "f" && param_set == "p1")
            return run_profile<sdsign::test_helpers::rsd_param<
                sdsign::secpar::L5, sdsign::proof_system_variant::f,
                sdsign::proof_system_set::set1, 1>>("256 f p1 set1", rounds);

        std::fprintf(stderr,
                     "set1 profile dispatch supports 128/192 s/f p0/p1\n");
        return 2;
    }

    if (sec == "128" && variant == "s" && param_set == "p0")
        return run_profile<sdsign::test_helpers::rsd_128_s_param<0>>("128 s p0", rounds);
    if (sec == "128" && variant == "f" && param_set == "p0")
        return run_profile<sdsign::test_helpers::rsd_128_f_param<0>>("128 f p0", rounds);
    if (sec == "128" && variant == "s" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_128_s_param<1>>("128 s p1", rounds);
    if (sec == "128" && variant == "f" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_128_f_param<1>>("128 f p1", rounds);
    if (sec == "192" && variant == "s" && param_set == "p0")
        return run_profile<sdsign::sdsign_192_s>("192 s", rounds);
    if (sec == "192" && variant == "f" && param_set == "p0")
        return run_profile<sdsign::sdsign_192_f>("192 f", rounds);
    if (sec == "192" && variant == "s" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_param<
            sdsign::secpar::L3, sdsign::proof_system_variant::s,
            sdsign::proof_system_set::set0, 1>>("192 s p1 set0", rounds);
    if (sec == "192" && variant == "f" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_param<
            sdsign::secpar::L3, sdsign::proof_system_variant::f,
            sdsign::proof_system_set::set0, 1>>("192 f p1 set0", rounds);
    if (sec == "256" && variant == "s" && param_set == "p0")
        return run_profile<sdsign::sdsign_256_s>("256 s p0 set0", rounds);
    if (sec == "256" && variant == "f" && param_set == "p0")
        return run_profile<sdsign::sdsign_256_f>("256 f p0 set0", rounds);
    if (sec == "256" && variant == "s" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_param<
            sdsign::secpar::L5, sdsign::proof_system_variant::s,
            sdsign::proof_system_set::set0, 1>>("256 s p1 set0", rounds);
    if (sec == "256" && variant == "f" && param_set == "p1")
        return run_profile<sdsign::test_helpers::rsd_param<
            sdsign::secpar::L5, sdsign::proof_system_variant::f,
            sdsign::proof_system_set::set0, 1>>("256 f p1 set0", rounds);

    std::fprintf(stderr, "invalid arguments: sec=%s variant=%s\n", argv[1], argv[2]);
    return 2;
}

} // namespace

int main(int argc, char** argv)
{
    return dispatch(argc, argv);
}
