# Shorter-VOLEitH-Signatures

> [!IMPORTANT]
> This repository corresponds to an earlier version of [ePrint 2026/1722](https://eprint.iacr.org/2026/1722).
>
> The implementation accompanying the **PKC 2027** paper is available at
> **[Shorter-VOLE-Based-Signatures](https://github.com/gby2023/Shorter-VOLE-Based-Signatures)**.
>
> For runtime comparisons with SDitH, please refer to the updated implementation,
> where both schemes use the SDitH v3 codebase.

This repository implements VOLE-in-the-Head (VOLEitH) signatures based on
the syndrome decoding (SD) problem and the permuted kernel problem (PKP),
as well as an SD-based ring-signature prototype.

The code is derived from
[faest-sign/faest-arch-opt](https://github.com/faest-sign/faest-arch-opt).

> **Status:** this is a research prototype. It has not received an independent
> security audit and should not be used in production.

## Build Requirements

- GCC or Clang with C++23 support
- [Meson](https://mesonbuild.com/)
- [Ninja](https://ninja-build.org/)
- Either:
  - an x86-64 CPU with AVX2, AES-NI, PCLMULQDQ, and VPCLMULQDQ; or
  - an AArch64 CPU with the Armv8.2-A AES/PMULL extensions.

On Debian or Ubuntu:

```shell
sudo apt install build-essential meson ninja-build
```

On macOS with Homebrew:

```shell
brew install meson ninja
```

The build uses XKCP for SHAKE and Catch2 for tests and benchmarks. Both are
fetched by Meson from `subprojects/`, so the first `meson setup` requires
network access.

## Supported Platforms

| OS      | Architecture              | Required ISA extensions                | Status                                  |
| ------- | ------------------------- | -------------------------------------- | --------------------------------------- |
| Linux   | x86-64                    | AVX2, AES-NI, PCLMULQDQ, VPCLMULQDQ    | Primary target, tested                  |
| Linux   | AArch64                   | Armv8.2-A AES/PMULL                    | Tested, including cross-build and CI    |
| macOS   | AArch64 (Apple silicon)   | Armv8.2-A AES/PMULL                    | Tested                                  |
| macOS   | x86-64                    | AVX2, AES-NI, PCLMULQDQ, VPCLMULQDQ    | Not tested                              |
| Windows | —                         | —                                      | Not supported                           |

The AArch64 cross-build requires the GNU AArch64 toolchain and
`qemu-aarch64-static`. On Debian or Ubuntu:

```shell
sudo apt install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu qemu-user-static
```

## Quick Start

The default build includes the SD signature, the PKP signature, and the ring
signature:

```shell
meson setup build --buildtype=release
meson compile -C build
meson test -C build --print-errorlogs
```

A reproducible Linux AArch64 cross-build can be configured with the supplied
cross-file:

```shell
meson setup build_aarch64 --cross-file cross-files/aarch64-linux-gnu.txt
meson compile -C build_aarch64
meson test -C build_aarch64 --print-errorlogs
```

## Signature from SD

The SD parameters are selected by security level and proof-system variant:

- Security level: `l1`, `l3`, or `l5`, corresponding to NIST security
  categories 1, 3, and 5.
- Variant: `s` for the smaller-signature parameter set, `f` for the faster
  parameter set.

The benchmark script runs keygen, sign, and verify for the default SD
parameter set. Without arguments it runs all six combinations:

```shell
./bench_sd.sh
./bench_sd.sh l1 s
./bench_sd.sh l3 f
./bench_sd.sh l5 s
```

## Signature from PKP

The PKP parameters are selected by security level and variant:

- Security level: `l1`, `l3`, or `l5`, corresponding to NIST security
  categories 1, 3, and 5.
- Variant: `s` for the smaller-signature parameter set, `f` for the faster
  parameter set.

Without arguments the script runs all six combinations:

```shell
./bench_pkp.sh
./bench_pkp.sh l1 s
./bench_pkp.sh l3 f
./bench_pkp.sh l5 s
```

## Ring Signature

The ring signature is enabled by default. Each run benchmarks a single ring
size over 50 iterations. The command takes the base-2 logarithm of the ring
size, defaults to `6` (a ring of size `2^6 = 64`), and supports exponents up
to `20`:

```shell
./bench_ring.sh
./bench_ring.sh 10
./bench_ring.sh 20
```

## Benchmarking Notes

By default the benchmark scripts do not pin execution to a CPU. On Linux,
set `BENCH_CPU_SET` to pin the run to one logical CPU, for example:

```shell
BENCH_CPU_SET=0 ./bench_sd.sh l1 s
```

Pinning uses `taskset`. `BENCH_CPU_SET` is ignored on macOS, where the native
QoS setting is used instead.

## Known-Answer Tests (KAT)

The deterministic cross-platform KAT can be reproduced with:

```shell
meson compile -C build test/kat_cross_platform
./build/test/kat_cross_platform kat_out
cd kat_out && sha256sum * | diff - ../test/kat_manifest.sha256
```

On macOS, replace `sha256sum *` with `shasum -a 256 *`.

The manifest covers the current public SD and PKP parameter sets.

## Source Layout

- SD parameters: [`src/rsd_parameters.hpp`](src/rsd_parameters.hpp) (instance)
  and [`src/vole_parameters.hpp`](src/vole_parameters.hpp) (proof system)
- PKP parameters: [`src/pkp_parameters.hpp`](src/pkp_parameters.hpp) (both the
  instance and the proof system)
- Ring-signature parameters:
  [`src/ring_signature/parameters.hpp`](src/ring_signature/parameters.hpp)
- Public key/signature API: [`src/sdsign.hpp`](src/sdsign.hpp)

## License

This repository is released under the MIT License; see
[`LICENSE`](LICENSE). It is derived from
[faest-sign/faest-arch-opt](https://github.com/faest-sign/faest-arch-opt),
whose original code is copyright the FAEST Team and is also MIT-licensed.
Third-party components under `subprojects/` keep their own licenses. See
[`NOTICE`](NOTICE) for the full attribution and copyright statements.
