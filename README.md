# gpg-vanity

**High-performance OpenPGP vanity key generator with CPU and GPU acceleration.**

![Language](https://img.shields.io/badge/language-C17-blue)
![OpenPGP](https://img.shields.io/badge/OpenPGP-v4-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
![CI](https://github.com/linmontfurry/gpg-vanity/actions/workflows/ci.yml/badge.svg)

`gpg-vanity` is a high-performance OpenPGP v4 vanity key generator written in C17. It generates Ed25519 signing and certification keys with customizable Key IDs and fingerprints, with optional Curve25519 encryption subkeys.

Designed for Git commit signing, release tags, package signatures, and personalized OpenPGP identities.

Unlike traditional brute-force generators, `gpg-vanity` supports GPU-accelerated timestamp sweeping, avoiding expensive elliptic-curve operations for every fingerprint candidate.

## Features

- **GPU acceleration** — CUDA, Metal, Vulkan, and OpenCL.
- **High-performance CPU search** — multithreaded timestamp sweeping.
- **Billions of fingerprint trials per second** on suitable hardware.
- **Custom vanity patterns** — Key ID and fingerprint prefixes, suffixes, and repeated hexadecimal characters.
- **Cryptographically secure randomness** — OS-generated Ed25519 secret seeds.
- **Standard OpenPGP exports** — compatible with GnuPG.
- **Encrypted private keys** — AES-256-CFB with iterated salted SHA-256 S2K.
- **Independent verification** — generated results are verified using GnuPG before export.
- **Cross-platform** — Linux x86_64/ARM64, macOS Apple Silicon, and Windows x64.
- **No GnuPG subprocess per candidate.**

## Performance

Example measured search rates:

| Backend | Hardware | Search rate |
|---|---|---:|
| CPU | 8 vCPU | 186 K keys/s |
| Fast | 8 vCPU | 15.5 M trials/s |
| OpenCL | AMD gfx942 | 10.76 B trials/s |

The OpenCL result represents an observed runtime measurement, not a guaranteed sustained benchmark.

CPU key generation rates and timestamp-sweep fingerprint trial rates measure different operations and should not be interpreted as equivalent fresh-key generation rates.

### Expected search time

Estimated search times at 10.76 billion fingerprint trials per second:

| Repeated suffix length | Expected candidates | Average search time |
|---|---:|---:|
| 8 | 2^28 | 25 ms |
| 10 | 2^36 | 6.4 seconds |
| 12 | 2^44 | 27.2 minutes |
| 13 | 2^48 | 7.27 hours |
| 14 | 2^52 | 4.84 days |
| 15 | 2^56 | 77.5 days |
| 16 | 2^60 | 3.4 years |

These estimates assume any repeated hexadecimal character is accepted and fingerprint trials behave as independent, uniformly distributed candidates.

Search is probabilistic. There is no guaranteed completion time.

## Supported backends

| Backend | Target | Description |
|---|---|---|
| `auto` | Cross-platform | Automatically selects an available backend |
| `cpu` | All supported CPUs | Generates a fresh Ed25519 key per candidate |
| `fast` | All supported CPUs | Multithreaded timestamp sweeping |
| `cuda` | NVIDIA GPUs | CUDA-accelerated search |
| `metal` | Apple Silicon | Native Metal compute acceleration |
| `vulkan` | Compatible GPUs | Cross-platform Vulkan compute |
| `opencl` | Compatible GPUs | OpenCL compute fallback |

Automatic GPU selection priority:

`CUDA → Metal → Vulkan → OpenCL`

GPU compatibility depends on the installed driver, runtime, and hardware architecture. Not every GPU supports every backend.

For example, AMD CDNA compute GPUs may support OpenCL while remaining unsupported by the Mesa RADV Vulkan driver.

An explicitly requested GPU backend fails if its device or runtime cannot be initialized.

## Installation

### Prebuilt binaries

Download the appropriate artifact from [GitHub Actions](https://github.com/linmontfurry/gpg-vanity/actions/workflows/ci.yml).

| Platform | Artifact |
|---|---|
| Linux x86_64 | `gpg-vanity-linux-x64` |
| Linux ARM64 | `gpg-vanity-linux-arm64` |
| macOS Apple Silicon | `gpg-vanity-macos-arm64` |
| Windows x64 | `gpg-vanity-windows-x64` |

Open a successful workflow run and download the corresponding artifact.

On Linux, check your architecture:

```sh
uname -m
```

Extract the downloaded ZIP archive, then extract the contained `tar.gz` archive. Keep the bundled `lib/` directory alongside the executable.

Alternatively, use GitHub CLI:

```sh
pkg=gpg-vanity-linux-x64

gh run download RUN_ID -n "$pkg" -D downloads

tar -xzf "downloads/$pkg.tar.gz" -C downloads

"downloads/$pkg/gpg-vanity" --version
```

Linux CI binaries are built on Ubuntu 24.04 and include OpenSSL and libsodium runtime libraries. Older distributions may encounter GLIBC compatibility issues.

Building from source is recommended when the prebuilt binary is incompatible with the host system.

GnuPG must be installed separately.

## Build from source

### Requirements

- CMake 3.20 or later
- C17-compatible compiler
- OpenSSL 3 or later
- libsodium (optional, recommended)
- GnuPG 2.2 or later
- Git for integration tests

### Linux

Install the build dependencies on Debian or Ubuntu:

```sh
sudo apt-get install -y \
    build-essential \
    cmake \
    libssl-dev \
    libsodium-dev \
    gnupg \
    git
```

Build and test:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### macOS

```sh
brew install cmake openssl@3 libsodium gnupg

cmake -S . -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"

cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### Windows

Requires Visual Studio 2022 and vcpkg.

```powershell
vcpkg install openssl:x64-windows libsodium:x64-windows

cmake -S . -B build `
    -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"

cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

### Build options

| Option | Description |
|---|---|
| `-DGV_NATIVE=ON` | Enables architecture-specific CPU optimization |
| `-DGV_SODIUM=ON` | Enables the optional libsodium backend |
| `-DGV_SANITIZE=ON` | Enables AddressSanitizer and UndefinedBehaviorSanitizer |

Native optimization uses `-mcpu=apple-m2` on Apple ARM64 or `-march=native` on Linux.

Release builds enable `-O3` and link-time optimization where supported.

Only enable native optimization when the resulting binary is intended for compatible hardware.

## Quick start

### Detect available devices

```sh
./build/gpg-vanity devices
```

### Benchmark

```sh
./build/gpg-vanity benchmark \
    --threads 8 \
    --duration 3
```

### Generate a vanity Key ID

```sh
./build/gpg-vanity generate \
    --keyid-prefix 9855 \
    --uid 'Name <email@example.com>'
```

### Generate a repeated hexadecimal suffix

```sh
./build/gpg-vanity generate \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

The repeated-character pattern matches a suffix consisting of the same hexadecimal character, without requiring a specific character in advance.

For example:

```text
ABCFFFFFFFFFFFFF
123AAAAAAAAAAAAA
9875555555555555
```

Always quote patterns containing `*` to prevent shell expansion.

## GPU acceleration

### NVIDIA — CUDA

```sh
./build/gpg-vanity generate \
    --backend cuda \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

### Apple Silicon — Metal

```sh
./build/gpg-vanity generate \
    --backend metal \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

### Vulkan

```sh
./build/gpg-vanity generate \
    --backend vulkan \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

### OpenCL

```sh
./build/gpg-vanity generate \
    --backend opencl \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

### CPU timestamp sweeping

```sh
./build/gpg-vanity generate \
    --backend fast \
    --threads 8 \
    --keyid-suffix '*************' \
    --uid 'Name <email@example.com>'
```

## Vanity patterns

The generator supports constraints on both the 64-bit Key ID and the complete 160-bit OpenPGP v4 fingerprint.

| Option | Description |
|---|---|
| `--keyid-prefix` | Match the beginning of the Key ID |
| `--keyid-suffix` | Match the end of the Key ID |
| `--fingerprint-prefix` | Match the beginning of the fingerprint |
| `--fingerprint-suffix` | Match the end of the fingerprint |

Rules are case-insensitive and combined using logical AND.

Overlapping constraints are counted only once. Contradictory constraints are rejected before searching.

A v4 fingerprint consists of 40 hexadecimal digits:

```text
XXXXXXXXXXXXXXXXXXXXXXXXYYYYYYYYYYYYYYYY
                        └──── Key ID ───┘
```

The Key ID corresponds to the final 16 hexadecimal digits.

### Fixed patterns

```sh
./build/gpg-vanity generate \
    --fingerprint-prefix 9855 \
    --uid 'Name <email@example.com>'
```

```sh
./build/gpg-vanity generate \
    --fingerprint-suffix 9855555555555555 \
    --uid 'Name <email@example.com>'
```

A fixed 16-digit pattern requires approximately 2^64 candidates on average and is generally computationally impractical.

### Additional options

| Option | Description |
|---|---|
| `--algorithm ed25519` | Select Ed25519 |
| `--count N` | Generate N independent matching keys |
| `--threads N` | Set the CPU worker count |
| `--threads 0` | Automatically detect logical CPUs |
| `--batch-size N` | Set random-byte batch size, from 1 to 256 |
| `--encryption-subkey` | Add a Curve25519 encryption subkey |
| `--output DIR` | Set the output directory |
| `--no-armor` | Export binary OpenPGP packets |
| `--config FILE` | Load a YAML configuration |
| `--unprotected` | Export an unencrypted private key |
| `--passphrase-fd FD` | Read the passphrase from an inherited descriptor |

Example:

```sh
./build/gpg-vanity generate \
    --config examples/config.yaml \
    --threads 4
```

## How it works

### Traditional brute-force search

The traditional approach generates a new Ed25519 key pair for every candidate:

```text
Secure random seed
        ↓
Ed25519 public key derivation
        ↓
OpenPGP public key packet
        ↓
SHA-1 fingerprint
        ↓
Pattern matching
```

Repeated elliptic-curve scalar multiplication makes this approach computationally expensive.

### Timestamp sweeping

An OpenPGP v4 primary-key fingerprint depends on the public key packet, including its creation timestamp.

`gpg-vanity` exploits this property by searching multiple creation timestamps for a securely generated Ed25519 key.

```text
OS-generated random seed
        ↓
Ed25519 public key
        ↓
Creation timestamp sweep
        ↓
Parallel SHA-1 fingerprint computation
        ↓
Vanity pattern matching
        ↓
CPU recomputation and verification
        ↓
OpenPGP key export
```

Instead of performing another scalar multiplication for every candidate, the timestamp-sweep backend computes another fingerprint using a different creation timestamp.

This makes the search particularly suitable for massively parallel GPU execution.

The exported creation timestamp is the matching timestamp at or before the search time, allowing the generated key to be used immediately.

The secret seed remains securely generated by the operating system. Timestamp sweeping does not require reduced-entropy seeds, predictable random-number generators, or scalar walking.

UIDs and self-signatures do not affect the primary-key fingerprint.

## Output

Generated keys are exported to:

```text
output/
├── FULLFINGERPRINT-public.asc
└── FULLFINGERPRINT-private.asc
```

Private files use mode `0600`, and public files use mode `0644`.

Existing files and symbolic links are never overwritten.

For binary exports:

```sh
./build/gpg-vanity generate \
    --keyid-prefix 9855 \
    --uid 'Name <email@example.com>' \
    --no-armor
```

The parent directory of a new output directory must already exist.

Progress is reported to stderr twice per second.

Pressing Ctrl+C wipes pending secrets and exits with status 130. Interrupted searches do not export pending results.

## Using generated keys

Import the generated private key into GnuPG:

```sh
gpg --import output/FULLFINGERPRINT-private.asc
```

Inspect the imported key:

```sh
gpg --list-secret-keys --keyid-format LONG
```

Configure Git signing:

```sh
git config user.signingkey FULLFINGERPRINT
git config commit.gpgsign true
```

Sign a commit:

```sh
git commit -S -m "Signed commit"
```

Sign a release tag:

```sh
git tag -s v1.0.0 -m "Signed release"
```

Always use the full fingerprint when identifying or trusting a key.

## Security

### Randomness

Secret seeds are generated using operating-system cryptographic randomness:

- `SecRandomCopyBytes` on macOS.
- `getrandom` on Linux.
- Platform-appropriate secure randomness on other supported systems.

The project does not use predictable PRNGs or deliberately reduced-entropy secret seeds.

### Private key protection

By default, the generator requests an export passphrase twice through the terminal.

Protected exports use:

- AES-256-CFB encryption.
- Iterated salted SHA-256 S2K.
- An S2K processing count of 65,011,712 octets.
- The SHA-1 integrity checksum required by the interoperable legacy secret-packet format.

Passphrases are never accepted through command-line arguments or YAML configuration.

For automation, use `--passphrase-fd`.

The `--unprotected` option explicitly disables final private-key encryption and cannot be combined with `--passphrase-fd`.

No plaintext secret key is staged in a temporary file or temporary GnuPG keyring.

### Independent verification

Before exporting a matching result, the generator uses GnuPG to independently verify:

- The exact primary-key fingerprint.
- UID self-certifications.
- Encryption subkey bindings.
- A detached proof of possession signed in memory.

The verification process does not receive the secret seed or export passphrase.

Existing exports can be checked using:

```sh
./build/gpg-vanity verify \
    output/FULLFINGERPRINT-private.asc
```

The `verify` command validates the public portion of the key. It does not decrypt the secret packet or validate its passphrase protection.

### Security considerations

Vanity fingerprints are cosmetic and do not provide additional cryptographic security.

Short and long Key IDs are not unique identities. Always verify the complete fingerprint through a trusted channel.

OpenPGP v4 and EdDSALegacy are deprecated by [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html). This project intentionally targets the legacy GnuPG-compatible v4 format using algorithm ID 22.

This implementation has not undergone an independent external cryptographic security audit.

## Testing

Run the complete test suite:

```sh
ctest --test-dir build --output-on-failure
```

Or use the Makefile wrapper:

```sh
make test
```

The seven CTest suites cover:

- OpenPGP v4 fingerprint vectors.
- Ed25519 signature vectors.
- SHA-1 and AES-CFB test vectors.
- S2K processing.
- Key ID extraction and vanity matching.
- Conflicting and overlapping constraints.
- Single-threaded and multithreaded recomputation.
- CSPRNG API sanity and failure handling.
- MPI encoding and ASCII armor corruption.
- Strict YAML parsing.
- File permissions and symlink protection.
- Tampered certifications, bindings, and possession proofs.
- Protected secret-key import into GnuPG.
- Git commit and tag signing.
- Curve25519 encryption and decryption.

CSPRNG sanity tests do not prove entropy quality. Security relies on the operating system's cryptographic randomness interface.

## Release builds

```sh
make release
```

Alternatively:

```sh
cd build
cpack
```

CPack creates a platform-specific archive containing `bin/gpg-vanity`.

CPack builds dynamically depend on the installed OpenSSL library. They are not universal standalone binaries or signed/notarized installers.

## Documentation

- [Validation and benchmarks](docs/VALIDATION.md)
- [Search algorithm and design](docs/SEARCH-DESIGN.md)
- [Prior art](docs/PRIOR-ART.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [CI builds and artifacts](https://github.com/linmontfurry/gpg-vanity/actions/workflows/ci.yml)
- [RFC 9580 — OpenPGP](https://www.rfc-editor.org/rfc/rfc9580.html)

## License

Released under the MIT License.

---

**Built for those who believe cryptographic identities can have a little personality.**
