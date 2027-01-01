# gpg-vanity

A C17 OpenPGP **v4** vanity key generator for macOS Apple Silicon, Linux
x86_64/ARM64, and Windows x64. Generates an Ed25519 signing/certification primary key and an
optional Curve25519 encryption subkey. Designed for Git commits, tags and package
signatures. Core search uses C and pthreads; no GnuPG subprocess runs per candidate.

## Build

Requires CMake 3.20+, a C17 compiler, OpenSSL 3+ development headers, and GnuPG 2.2+
on PATH for independent verification. Git is needed for integration tests.

```sh
# macOS (Apple Clang)
brew install cmake openssl@3 libsodium gnupg
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# Linux (GCC or Clang, distribution packages: cmake libssl-dev libsodium-dev gnupg git)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# Makefile wrapper
make test
```

```powershell
# Windows x64 (Visual Studio 2022, vcpkg OpenSSL 3 and libsodium, GnuPG on PATH)
vcpkg install openssl:x64-windows libsodium:x64-windows
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

在 [Actions](https://github.com/linmontfurry/gpg-vanity/actions/workflows/ci.yml) 打开一次成功的运行，到 **Artifacts** 下载对应平台的成品。Linux 在 Ubuntu 24.04 上构建，发布包包含 OpenSSL 和 libsodium 运行库，生成和验证密钥还需要系统提供 `gpg`。

Linux 上先运行 `uname -m`。输出 `x86_64` 时选 `gpg-vanity-linux-x64`，输出 `aarch64` 时选 `gpg-vanity-linux-arm64`。浏览器下载后先解开 GitHub 的 ZIP，再解开里面的 tar.gz；保留可执行文件旁的 `lib/` 目录。

```sh
# 从仓库目录用已登录的 GitHub CLI 下载，ARM64 用户将 x64 改为 arm64
pkg=gpg-vanity-linux-x64
gh run download RUN_ID -n "$pkg" -D downloads
tar -xzf "downloads/$pkg.tar.gz" -C downloads
"downloads/$pkg/gpg-vanity" --version
```

macOS 和 Windows 的 artifact 名称分别是 `gpg-vanity-macos-arm64` 和 `gpg-vanity-windows-x64`。

`-DGV_NATIVE=ON` enables `-mcpu=apple-m2` on Apple ARM64, or `-march=native`
on Linux. Use this only for binaries intended for the build machine. Release
always enables `-O3` and link-time optimization when the toolchain supports it.
If libsodium headers and a library are installed, CMake enables an optional
direct seed-to-public-key backend with `-DGV_SODIUM=ON`. OpenSSL EVP remains the
fallback. macOS builds include a Metal timestamp-sweep kernel. `-DGV_SANITIZE=ON`
enables ASan/UBSan.

## Usage

```sh
./build/gpg-vanity devices
./build/gpg-vanity benchmark --threads 8 --duration 3

./build/gpg-vanity generate --algorithm ed25519 \
  --keyid-prefix 9855 --uid 'FurryStar <admin@furry.blue>' --count 1

./build/gpg-vanity generate --keyid-suffix '************' --uid 'Name <email>'
./build/gpg-vanity generate --fingerprint-prefix 9855 --uid 'Name <email>'
./build/gpg-vanity generate --fingerprint-suffix 9855555555555555 --uid 'Name <email>'

./build/gpg-vanity generate --config examples/config.yaml --threads 4
./build/gpg-vanity verify output/FULLFINGERPRINT-private.asc
```

The last 16-digit example is accepted but is computationally impractical: it
needs about 2^64 candidates on average. Each distinct constrained hex digit
multiplies expected work by 16. Overlapping rules are counted once. Four digits
need about 65,536 candidates; eight need about 4.3 billion. Search is probabilistic
and has no guaranteed completion time.

Rules are case insensitive and combine with AND. Key ID prefix starts at digit
25 of the 40-digit v4 fingerprint; Key ID suffix and fingerprint suffix share
the same ending. Contradictory rules fail before searching. `--count` selects
how many independent hits to generate. `--threads 0` uses detected logical CPUs,
and `--batch-size 1..256` controls OS random-byte batching. Progress is written
to stderr twice per second. Ctrl+C wipes pending secrets and exits with 130;
an interrupted search does not export its pending results.

Output defaults to `./output/FULLFINGERPRINT-public.asc` and
`FULLFINGERPRINT-private.asc`. Existing files and symlinks are never replaced.
Private files have mode 0600 and public files 0644. Use `--output DIR`,
`--no-armor` for binary `.pgp` files, and `--encryption-subkey` for cv25519.
The parent of a new output directory must already exist.

## Secret protection and verification

By default the program asks twice on `/dev/tty` for an export passphrase.
For automation, supply one line on an inherited descriptor with
`--passphrase-fd 3`. Passphrases are never accepted in command arguments or YAML.
`--unprotected` explicitly requests a plaintext **final** private export.
Do not combine it with `--passphrase-fd`. No plaintext secret key is staged in
a temporary file or temporary GnuPG keyring.

Protected exports use OpenPGP iterated salted SHA-256 S2K (65,011,712 hashed
octets), AES-256-CFB, and the secret-packet SHA-1 integrity checksum required
by this interoperable legacy protection format. Use a strong passphrase.
These are GnuPG-readable OpenPGP secret packets; no proprietary wrapper is used.

Before writing each result, GnuPG independently imports **public** packets,
checks the exact fingerprint, all UID self-certifications and subkey bindings,
and verifies a detached possession proof signed in memory. It does not receive
the secret seed or passphrase. `verify FILE` similarly checks the public part;
it explicitly does **not** decrypt or validate secret packet protection. The
integration suite separately imports protected secret exports into an isolated
GnuPG home and tests Git commit/tag signatures and cv25519 decryption.

```sh
# Import the final key into your own persistent GnuPG home, then use full fingerprint
gpg --import output/FULLFINGERPRINT-private.asc
git config user.signingkey FULLFINGERPRINT
git config commit.gpgsign true
git commit -S -m 'Signed commit'
git tag -s v1.0.0 -m 'Signed release'
```

Vanity text is cosmetic. Verify the full fingerprint when establishing identity;
short or long Key IDs are not unique identities. RFC 9580 deprecates v4 and
EdDSALegacy in favor of v6/new algorithm IDs. This project deliberately implements
the requested GnuPG v4 compatibility format (algorithm 22), not v6.
See [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html).

## Search correctness and performance

`auto` and `fast` search the OpenPGP creation timestamp of one OS-random
Ed25519 key, walking backward from the current second. That field is the only
fingerprint input besides the public key, and changing it costs one SHA-1
instead of another scalar multiplication. The exported creation time is the
timestamp that matched. It is at or before the search second, so the key is
usable immediately. The 32-byte seed still comes from `SecRandomCopyBytes` or
`getrandom`; there is no reduced-entropy seed, predictable PRNG, or scalar walk.
`--backend cpu` keeps the older contract: one fresh seed per candidate and the
wall-clock second after that public key is derived. UIDs and self-signatures do
not affect a primary fingerprint.

macOS uses Security for randomness, CommonCrypto for hashing/AES, and libsodium
for Ed25519/X25519 when installed. OpenSSL EVP is the portable fallback because
public macOS C crypto APIs do not expose these curves. Linux uses the same
libsodium preference with OpenSSL fallback. Stack buffers, compiled nibble masks,
independent worker state and batched relaxed atomic counters keep the normal
search path free of application mutexes.

`benchmark` measures the selected backend. `cpu` reports fresh keys per second.
`auto`, `fast`, and `metal` report fingerprint trials per second: each trial is
one creation timestamp of a real key. Those rates are not fresh-key rates.
`auto` tries CUDA, then Metal, then Vulkan, and only then OpenCL. CUDA is the
NVIDIA path. Vulkan covers current AMD, Intel, and NVIDIA drivers. OpenCL is
the last GPU fallback for older machines. Metal covers Apple Silicon. A hit is
recomputed on the CPU before it is kept. `--backend fast` forces the CPU sweep.
`--backend cuda`, `vulkan`, `opencl`, or `metal` fails if that device cannot load.

Measured local results, build details and limits are in
[docs/VALIDATION.md](docs/VALIDATION.md). The algorithm rationale is in
[docs/SEARCH-DESIGN.md](docs/SEARCH-DESIGN.md), prior work in
[docs/PRIOR-ART.md](docs/PRIOR-ART.md), and the supported strict YAML subset in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Tests and releases

The seven CTest suites cover RFC v4 fingerprint and Ed25519 signature vectors,
SHA-1 vectors, Key ID extraction, matching and conflicting rules, independent
single/multithread recomputation, CSPRNG API sanity/failure, NIST AES-CFB and S2K,
MPI leading zeroes, armor corruption, strict config parsing, permissions,
no-overwrite/symlink behavior, tampered certifications/bindings/proofs, protected
GnuPG import, Git commit/tag signing, and subkey encryption roundtrip. CSPRNG
sanity checks are not a proof of entropy; security comes from the OS interface.

```sh
make release
# Or, after a successful Release build and test run:
cd build && cpack
```

CPack creates a platform-specific tar archive containing `bin/gpg-vanity`.
The binary dynamically depends on the installed OpenSSL library. It is not a
standalone universal binary or a signed/notarized installer. CI has Linux
x86_64 and ARM64 jobs. This workspace validation ran on macOS Apple Silicon.

MIT licensed. This is a new implementation and has not undergone an external
cryptographic security audit.
