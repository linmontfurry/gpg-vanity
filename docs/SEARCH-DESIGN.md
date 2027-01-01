# Search design — before implementation

## Format and compatibility target

This project deliberately generates version 4 keys for existing GnuPG/Git
installations, as requested. RFC 9580 (2024) now recommends v6 and says v4 is
deprecated; this project therefore targets the widely used v4 compatibility
profile and must say so clearly to users. The fingerprint is SHA-1 over
`99 || u16be(body_length) || body`.
The long key ID is fingerprint bytes 12..19, never bytes 0..7. SHA-1 is used
only where the v4 fingerprint format requires it; self-certifications use SHA-256.
The v4 Ed25519 encoding used by GnuPG is EdDSALegacy (algorithm 22), with OID
`2B06010401DA470F01`, a 263-bit MPI containing `40 || public_key[32]`, and a
32-byte seed stored as an MPI. RFC 9580 deprecates algorithm 22. Algorithm 27
is the newer Ed25519 representation, but deployment support in existing GnuPG
v4 key workflows must be established before changing this target. This is not
a claim of v6 conformance.

## What may vary safely

For an Ed25519 public key packet, the meaningful fields are the version,
creation timestamp, algorithm, curve OID, and public point. UID and signature
subpackets do not enter the primary key fingerprint. Invalid curve points,
padding the MPI, changing its bit count, inventing fields, or changing the
fingerprint algorithm are not search spaces.

The v4 fingerprint has two variable fields: the 32-byte public key and the
32-bit creation timestamp. A new public key costs a SHA-512 plus a base-point
multiplication. A new timestamp costs one SHA-1 of the same 54-byte preimage.
`auto` and `fast` therefore generate one OS-random Ed25519 seed and walk the
creation timestamp backward from the current second. The matched timestamp is
what the packet stores. It is not an independent claim that the operator sat
down at that historical second; it is the coordinate that satisfied the
fingerprint. Searching backward, rather than into the future, keeps the key
valid now. `--backend cpu` still stamps each fresh key with the wall-clock
second observed after public-key generation. The timestamp is never accepted
from configuration or the CLI.

Conditioning a uniformly random key on a public fingerprint predicate is
rejection sampling, not a predictable seed generator. There is no seed counter,
shared PRNG, fixed seed entropy, scalar walk, or RNG fallback. Very long vanity
constraints are computationally infeasible, not a reason to reduce entropy.

## Search engine

Each pthread owns its seed batch, key-provider context, packet buffer and hash
state. OS random bytes are fetched in batches; all seeds are independent.
Only public-key derivation, 51-byte packet construction, a single 54-byte
fingerprint hash and a compiled nibble-mask comparison run per candidate.
UIDs, signatures, S2K protection, armor, disk I/O and GnuPG run only for hits.
The 54-byte fingerprint preimage fits in one SHA-1 block after padding. Cloning
a SHA context after the tiny constant prefix cannot save a compression round;
the system one-shot function is the baseline. We benchmark context cloning
separately and do not assume it is faster.

Workers aggregate attempt counters before relaxed atomic publication; the
main thread uses CLOCK_MONOTONIC for rates and progress. A mutex is used only
to claim hits, never on the ordinary candidate path. SIGINT/SIGTERM handlers
only set sig_atomic_t, then threads wipe secrets and join normally. Benchmark
results measure complete candidates as well as hash-only work, so a SHA-only
GPU speedup cannot be mistaken for a key generation speedup.

## Output and verification

Construct full v4 UID self-certifications only after a hit. Optional cv25519
subkeys receive independent randomness, a real timestamp, and a primary-key
binding signature. Files use exclusive creation: private 0600, public 0644.
Secret key buffers are wiped. GnuPG verification imports only public material
into an isolated directory, checks the self-certification/binding signature,
compares the fingerprint, and verifies a possession proof signed in memory.
No unencrypted secret key is staged in a temporary file or a temporary GnuPG
keyring. Passphrases come from a terminal or an inherited file descriptor, not
argv, config, or logs. Native OpenPGP iterated salted S2K/AES-256-CFB protection
is applied in memory before writing an encrypted secret export.

## Optimization gates

Start with native C17 + pthreads, CommonCrypto/Security on macOS, and OpenSSL 3+
on Linux. When libsodium is installed, its direct seed-to-public-key API is
preferred for Ed25519 and X25519. OpenSSL's public EVP API remains the portable
fallback because the macOS public C frameworks do not expose an Ed25519
primitive. No homemade ECC. Release uses -O3 and LTO when supported. Native
architecture tuning is opt-in for portable binaries.
Apple Silicon uses the CPU SHA-1 instructions for the timestamp sweep. The GPU
kernels hash the same one-block preimage. Word 1 is the only word that changes,
and the message schedule is linear in that word, so the host expands the other
words once per key. The device applies a fixed XOR of rotated timestamps and
still runs all 80 rounds. It does not implement elliptic-curve arithmetic.
Every GPU hit is recomputed with the CPU digest before a candidate is recorded.
`--backend cpu` remains the fresh-key path and does not use that kernel.

## References

- RFC 4880 §5.5, §5.2 and §12.2: https://www.rfc-editor.org/rfc/rfc4880
- RFC 9580 §5.2.3.3, §5.5.5.5, §9.2.1: https://www.rfc-editor.org/rfc/rfc9580
- RFC 8032 §5.1: https://www.rfc-editor.org/rfc/rfc8032
- GnuPG source and independent parser: https://dev.gnupg.org/source/gnupg/
- Timestamp-sweep examples reviewed: https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu,
  https://github.com/TransparentLC/opencl_vanity_gpg,
  https://github.com/LeeeeT/pgp-vanity. They are not used as format authorities.

Research notes and measured validation are recorded separately in VALIDATION.md.
