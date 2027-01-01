# Supported YAML subset

`--config FILE.yaml` loads configuration before command-line overrides, regardless
of the position of `--config`. The parser is deliberately small and has no YAML
library dependency. It supports one document with root scalar keys and exactly
two-space indentation for the `search`, `performance` and `output` sections.
Blank lines and `#` comments outside quotes are supported. CRLF is accepted.

Quoted strings use single or double quotes. A single quote is escaped as `''` in
a single-quoted string. Double-quoted strings support `\\`, `\"`, `\/`, `\n`,
`\r` and `\t`; control characters are rejected in UIDs and paths after decoding.
Hexadecimal vanity rules must be quoted, including strings made only of digits.
Unquoted `null` clears a rule. Rules are normalized to uppercase.

`algorithm` and `performance.backend` accept quoted or unquoted string tokens.
Booleans must be unquoted `true` or `false`. Integer values are unsigned decimal.
`duration` accepts positive finite decimal numbers, optionally in exponent form.
Mappings, sequences, aliases, anchors, tags, multiline strings, Unicode escapes,
document markers, tabs, embedded NUL bytes, unknown fields and duplicate fields
are rejected. An invalid file leaves the original configuration unchanged.

Supported keys and defaults:

| Location | Key | Default / accepted values |
| --- | --- | --- |
| root | `algorithm` | `ed25519` only |
| root | `uid` | empty; required for `generate`, at most 1024 bytes |
| root | `encryption_subkey` | `false` |
| root | `unprotected` | `false`; explicit plaintext private export |
| `search` | `keyid_prefix`, `keyid_suffix` | `null`; 0–16 hex digits or `*` |
| `search` | `fingerprint_prefix`, `fingerprint_suffix` | `null`; 0–40 hex digits or `*` |
| `search` | `count` | `1`; 1–10000 |
| `performance` | `backend` | `auto`; `auto`, `cpu`, `fast`, `metal`, `cuda`, `vulkan`, or `opencl` |
| `performance` | `threads` | `0`; 0–256, zero selects online CPU count |
| `performance` | `batch_size` | `32`; 1–256 |
| `performance` | `duration` | `3.0`; benchmark duration in seconds |
| `output` | `directory` | `"./output"`; nonempty, at most 4095 bytes |
| `output` | `armor` | `true` |

Rules are combined with AND. Overlapping rules must agree on every constrained
fingerprint digit. `*` is a repeated digit: every `*` in the combined rules must
be the same hexadecimal character, so `************` matches `111111111111` and
`222222222222` but not `121212121212`. Quote it in the shell. Key ID rules refer to fingerprint digits 25–40. YAML never
accepts creation timestamps, private seeds or export passphrases.
