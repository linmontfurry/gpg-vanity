# Existing vanity generator research

The following projects informed the search-space analysis. No implementation
code or ECC arithmetic was copied from them.

- [cuihaoleo/gpg-fingerprint-filter-gpu](https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu)
  uses CUDA and exposes timestamp offset/base options. Its README requires
  importing a key without a self-signed UID, then adding a real UID manually.
- [TransparentLC/opencl_vanity_gpg](https://github.com/TransparentLC/opencl_vanity_gpg)
  supports Ed25519 and cv25519. It documents changing timestamps as the cheap
  inner search loop, including selectable past/future direction and range.
- [LeeeeT/pgp-vanity](https://github.com/LeeeeT/pgp-vanity) documents scanning a
  32-bit creation-time space for a fixed Ed25519 key pair using HIP or CUDA.

These are useful demonstrations of GPU hashing. Their advertised hash rates
measure a different workload from independent fresh-key generation with truthful
creation metadata. This project rejects that timestamp sweep and measures full
CSPRNG seed generation, Ed25519 public-key derivation, v4 fingerprinting and
matching. See [SEARCH-DESIGN.md](SEARCH-DESIGN.md).
