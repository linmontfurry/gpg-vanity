// Intentionally no search kernel: timestamp sweeping violates the truthful-time
// requirement. A future backend must derive fresh Ed25519 public keys from OS
// random seeds, pass independent GnuPG tests, and beat the full CPU benchmark.
// This file is a documented extension point, not an advertised working backend.
