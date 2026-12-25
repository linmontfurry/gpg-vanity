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

Metal device detection is available with `-DGV_METAL_PROBE=ON`. A Metal search
backend remains disabled because a correct end-to-end implementation would
need fresh-seed Ed25519 derivation and independent OpenPGP/GnuPG verification.
Hash-only GPU work would not measure the requested key-generation workload.

The output validator and key-construction tests also passed under AddressSanitizer
and UndefinedBehaviorSanitizer. The CSPRNG tests verify API success and basic
non-repetition. They do not attempt to prove entropy, which is supplied by the
operating system interfaces.
