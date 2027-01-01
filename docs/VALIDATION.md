# Validation record

Environment used for this record

- macOS Darwin ARM64 on Apple M2
- Apple Clang 21
- OpenSSL 3.6.3 from Homebrew
- libsodium 1.0.22 from Homebrew
- GnuPG 2.5.21 and Git from Homebrew
- Release flags `-O3 -mcpu=apple-m2`

The Release build completed with `cmake --build build-release --parallel`.
CTest completed all seven suites. The integration suite imports protected
private exports into an isolated GnuPG home, signs a Git commit and tag,
decrypts a Curve25519 message, checks binary exports, exercises wrong
passphrase failure, checks CLI/YAML overrides, and interrupts an impossible
search with SIGINT.

With the optional libsodium backend and LTO, the measured complete-candidate
throughput with eight pthread workers and a 128-seed random batch was 368,953
candidates per second in the latest run. Consecutive runs measured
362,000 to 374,000 candidates per second. The one-thread result was about
74,000 candidates per second. The OpenSSL-only fallback measured 164,751
candidates per second in an earlier run. SHA-1-only numbers
were about 6.3 million hashes per second, while the EVP cloned-prefix
microbenchmark was about 22 million hashes per second. Those measurements are
reported separately because public-key derivation dominates a complete
candidate.

Batch sizes 1, 32, 128 and 256 were measured. 128 was the best stable setting
in this run. Thread counts 1, 2, 4, 8, 12 and 16 were measured. Eight workers
were fastest on this eight-logical-CPU M2 configuration. The default automatic
thread count uses the online CPU count and users can override it with
`--threads`.

The search path uses independent OS-random seeds, libsodium Ed25519 public-key
derivation when available, OpenSSL fallback, a 54-byte OpenPGP v4 fingerprint
preimage, and a compiled byte mask.
The matcher has an SSE2 fast path on x86 and a bounds-safe scalar tail. No
custom elliptic-curve arithmetic or unmeasured SIMD replacement was added.

Measured on this M2, Release build. GPU samples are 3 seconds unless noted.
The GPU kernels expand the SHA-1 schedule once per key with word 1 cleared,
then each trial only XORs a fixed pattern of rotated timestamps. That is the
whole algebraic shortcut: the 80 rounds still run.

- `--backend cpu --threads 8 --batch-size 128`: 367,609 fresh keys/s
- `--backend fast --threads 8`: about 200–230 million fingerprint trials/s. The CPU uses the ARM SHA-1 instructions and moves with thermals.
- `--backend metal` and `--backend auto`: 1.21 to 1.33 billion fingerprint trials/s. The first two runs were 1.31 and 1.33 billion. Later runs on a warm chip were about 1.21 to 1.28 billion.
- `--backend opencl` on Apple's fallback stack: 1.23 billion in one 2-second sample. `auto` still prefers Metal.

CUDA and Vulkan use the same schedule shortcut, four timestamps per thread.
This machine has no CUDA driver and no Vulkan loader, so those rates are not measured here.

An 8-digit key ID suffix (`98555555`) produced a GnuPG-verified key from the
CPU sweep in one 8.0 second sample. Trial rates are not fresh-key rates. GPU
hits are recomputed on the CPU before they are kept. Running the CPU sweep
beside Metal did not raise the total rate on this M2, so `auto` does not do that.

CUDA loads `libcuda` and `libnvrtc` at runtime. Vulkan loads `libvulkan` and
runs a SPIR-V compute shader compiled from `gpu/search.comp`. Neither backend
needs a vendor SDK at build time. This M2 has no Vulkan loader, so `auto`
still selects Metal. NVIDIA prefers CUDA. AMD and Intel use Vulkan. OpenCL remains the last GPU
fallback. x86 CPUs
with SHA-NI use those instructions after a one-block check against the scalar
implementation.

The output validator and key-construction tests also passed under AddressSanitizer
and UndefinedBehaviorSanitizer. The CSPRNG tests verify API success and basic
non-repetition. They do not attempt to prove entropy, which is supplied by the
operating system interfaces.
