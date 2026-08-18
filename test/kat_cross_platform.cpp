#include "pkp_parameters.hpp"
#include "rsd_parameters.hpp"
#include "sdsign.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>

namespace
{
namespace fs = std::filesystem;

template <std::size_t N> std::array<uint8_t, N> fixed_seed(uint8_t domain)
{
    std::array<uint8_t, N> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i)
        seed[i] = static_cast<uint8_t>(domain + 29U * i + (i >> 1));
    return seed;
}

template <std::size_t N>
bool write_vector(const fs::path& path, const std::array<uint8_t, N>& value)
{
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(value.data()), value.size());
    return out.good();
}

template <typename P> bool run_scheme(std::string_view name, const fs::path& output_dir)
{
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<P>> pk{};
    std::array<uint8_t, sdsign::SDSIGN_PACKED_SECRET_KEY_BYTES<P>> sk{};
    std::array<uint8_t, sdsign::SDSIGN_SIGNATURE_BYTES<P>> sig{};
    const auto keygen_seed = fixed_seed<sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<P>>(0x21);
    const auto sign_seed = fixed_seed<P::secpar_bytes>(0xa7);
    constexpr std::array<uint8_t, 41> message = {
        'V', 'O', 'L', 'E', '-', 'b', 'a', 's', 'e', 'd', '-', 'S', 'D', '/', 'P', 'K', 'P',
        ' ', 'c', 'r', 'o', 's', 's', '-', 'p', 'l', 'a', 't', 'f', 'o', 'r', 'm', ' ', 'K',
        'A', 'T', ' ', 'v', '1', 0x00, 0xff};

    const bool keygen_ok = sdsign::sdsign_keygen<P>(
        pk.data(), sk.data(), keygen_seed.data(), keygen_seed.size());
    const bool sign_ok = keygen_ok && sdsign::sdsign_sign<P>(
        sig.data(), message.data(), message.size(), sk.data(), sign_seed.data(), sign_seed.size());
    const bool verify_ok = sign_ok && sdsign::sdsign_verify<P>(
        sig.data(), message.data(), message.size(), pk.data());

    const fs::path base = output_dir / std::string(name);
    const bool write_ok = write_vector(base.string() + ".pk", pk)
                       && write_vector(base.string() + ".sk", sk)
                       && write_vector(base.string() + ".sig", sig);
    std::cout << name << '\t' << pk.size() << '\t' << sk.size() << '\t' << sig.size()
              << '\t' << keygen_ok << '\t' << sign_ok << '\t' << verify_ok << '\t'
              << write_ok << '\n';
    return keygen_ok && sign_ok && verify_ok && write_ok;
}

template <sdsign::secpar S, sdsign::proof_system_variant V>
using default_rsd = sdsign::sdsign_rsd_parameter_set<S, V, sdsign::proof_system_set::set1, 0>;

#define RUN_DEFAULT_RSD(LABEL, LEVEL, VARIANT)                                                     \
    ok &= run_scheme<default_rsd<sdsign::secpar::LEVEL, sdsign::proof_system_variant::VARIANT>>( \
        "sd-" #LABEL "-" #VARIANT, output_dir)

bool run_all(const fs::path& output_dir)
{
    bool ok = true;
    std::cout << "scheme\tpk_bytes\tsk_bytes\tsig_bytes\tkeygen\tsign\tverify\twrite\n";
    RUN_DEFAULT_RSD(l1, L1, s);
    RUN_DEFAULT_RSD(l1, L1, f);
    RUN_DEFAULT_RSD(l3, L3, s);
    RUN_DEFAULT_RSD(l3, L3, f);
    RUN_DEFAULT_RSD(l5, L5, s);
    RUN_DEFAULT_RSD(l5, L5, f);
    ok &= run_scheme<sdsign::pkp_128_s>("pkp-l1-s", output_dir);
    ok &= run_scheme<sdsign::pkp_128_f>("pkp-l1-f", output_dir);
    ok &= run_scheme<sdsign::pkp_192_s>("pkp-l3-s", output_dir);
    ok &= run_scheme<sdsign::pkp_192_f>("pkp-l3-f", output_dir);
    ok &= run_scheme<sdsign::pkp_256_s>("pkp-l5-s", output_dir);
    ok &= run_scheme<sdsign::pkp_256_f>("pkp-l5-f", output_dir);
    return ok;
}

#undef RUN_DEFAULT_RSD
} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " OUTPUT_DIRECTORY\n";
        return 2;
    }
    const fs::path output_dir(argv[1]);
    std::error_code error;
    fs::create_directories(output_dir, error);
    if (error)
    {
        std::cerr << "cannot create output directory: " << error.message() << '\n';
        return 2;
    }
    return run_all(output_dir) ? 0 : 1;
}
