#!/bin/sh
# End-to-end tests use a public test passphrase and only protected secret files.
set -eu
binary=$1
build=$2
case "$binary" in /*) ;; *) binary="$(pwd)/$binary" ;; esac
case "$build" in /*) ;; *) build="$(pwd)/$build" ;; esac
root=$(mktemp -d "$build/integration.XXXXXX")
export GNUPGHOME="$root/gnupg"
mkdir -m 700 "$GNUPGHOME"
cleanup() {
    if command -v gpgconf >/dev/null 2>&1; then
        gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || :
    fi
    rm -rf "$root"
}
trap cleanup EXIT HUP INT TERM

# Invalid and conflicting rules fail as usage errors before password input/search.
status=0
"$binary" generate --uid 'Invalid' --keyid-prefix 0x42 --quiet \
    --output "$root/invalid" --passphrase-fd 0 </dev/null >"$root/invalid.log" 2>&1 || status=$?
[ "$status" -eq 2 ] && [ ! -e "$root/invalid" ]
status=0
"$binary" generate --uid 'Conflicting' --keyid-suffix A --fingerprint-suffix B --quiet \
    --output "$root/conflicting" --passphrase-fd 0 </dev/null >"$root/conflicting.log" 2>&1 || status=$?
[ "$status" -eq 2 ] && [ ! -e "$root/conflicting" ]

# An absent/empty supplied passphrase never falls back to plaintext export.
status=0
"$binary" generate --uid 'No passphrase' --quiet --output "$root/no-passphrase" \
    --passphrase-fd 0 </dev/null >"$root/no-passphrase.log" 2>&1 || status=$?
[ "$status" -ne 0 ] && [ ! -e "$root/no-passphrase" ]

# CLI overrides win even when --config appears after the overriding options.
cat >"$root/config.yaml" <<CONFIG
algorithm: ed25519
uid: "Config UID must be overridden <config@example.invalid>"
search:
  keyid_suffix: "F"
  count: 3
performance:
  backend: cpu
  threads: 1
output:
  directory: "$root/config-output-unused"
  armor: true
CONFIG
"$binary" generate --uid 'Vanity Integration <vanity@example.invalid>' \
    --keyid-suffix a --count 2 --threads 2 --encryption-subkey \
    --output "$root/keys" --quiet --passphrase-fd 3 --config "$root/config.yaml" 3<<'PASSPHRASE'
gpg-vanity public integration passphrase
PASSPHRASE
[ ! -e "$root/config-output-unused" ]

# A prohibitively unlikely 160-bit target keeps the search active for SIGINT.
"$binary" generate --uid 'Interrupted search <stop@example.invalid>' --threads 2 \
    --fingerprint-prefix 0000000000000000000000000000000000000000 \
    --quiet --output "$root/interrupted" --passphrase-fd 3 \
    >"$root/interrupted.log" 2>&1 3<<'PASSPHRASE' &
gpg-vanity public integration passphrase
PASSPHRASE
search_pid=$!
sleep 1
kill -INT "$search_pid"
status=0
wait "$search_pid" || status=$?
[ "$status" -eq 130 ] && [ ! -e "$root/interrupted" ]

set -- "$root"/keys/*-private.asc
[ "$#" -eq 2 ]
private=$1
fingerprint=$(basename "$private" -private.asc)
case "$fingerprint" in *A) ;; *) echo 'key ID suffix mismatch' >&2; exit 1 ;; esac
public="$root/keys/$fingerprint-public.asc"
[ -f "$public" ]
for key in "$root"/keys/*-private.asc; do
    "$binary" verify "$key"
    case "$(uname -s)" in
        Darwin) mode=$(stat -f %Lp "$key") ;;
        *) mode=$(stat -c %a "$key") ;;
    esac
    [ "$mode" = 600 ]
done
for key in "$root"/keys/*-public.asc; do
    case "$(uname -s)" in
        Darwin) mode=$(stat -f %Lp "$key") ;;
        *) mode=$(stat -c %a "$key") ;;
    esac
    [ "$mode" = 644 ]
done

gpg --no-options --batch --pinentry-mode loopback --passphrase-fd 3 \
    --import "$private" 3<<'PASSPHRASE'
gpg-vanity public integration passphrase
PASSPHRASE
gpg --no-options --batch --with-colons --list-secret-keys "$fingerprint" >"$root/secret-list"
grep -q 'Vanity Integration <vanity@example.invalid>' "$root/secret-list"
awk -F: '$1 == "sec" && $4 == 22 { primary++ }
           $1 == "ssb" && $4 == 18 && $12 ~ /e/ { encryption++ }
           $1 == "fpr" && $10 == expected { matches++ }
           END { exit !(primary == 1 && encryption == 1 && matches == 1) }' \
    expected="$fingerprint" "$root/secret-list"

# Confirm GnuPG kept imported private material protected on disk.
for key in "$GNUPGHOME"/private-keys-v1.d/*.key; do
    grep -q '(protected-private-key' "$key"
done

# A wrapper supplies the test passphrase on an inherited descriptor, never argv.
cat >"$root/gpg-sign" <<'WRAPPER'
#!/bin/sh
exec gpg --no-options --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<'PASSPHRASE'
gpg-vanity public integration passphrase
PASSPHRASE
WRAPPER
chmod 700 "$root/gpg-sign"
git init -q "$root/repository"
git -C "$root/repository" config user.name 'Vanity Integration'
git -C "$root/repository" config user.email vanity@example.invalid
git -C "$root/repository" config user.signingkey "$fingerprint"
git -C "$root/repository" config gpg.program "$root/gpg-sign"
git -C "$root/repository" -c commit.gpgsign=true commit --quiet --allow-empty -m 'Signed integration fixture'
git -C "$root/repository" verify-commit HEAD
git -C "$root/repository" tag --sign --message 'Signed integration tag' integration-v1
git -C "$root/repository" verify-tag integration-v1

printf '%s\n' 'Curve25519 encryption fixture' >"$root/message"
gpg --no-options --batch --trust-model always --recipient "$fingerprint" \
    --output "$root/message.gpg" --encrypt "$root/message"
# Clear cached unlock credentials before checking rejection of a wrong passphrase.
gpgconf --homedir "$GNUPGHOME" --kill gpg-agent
status=0
gpg --no-options --batch --pinentry-mode loopback --passphrase-fd 3 \
    --output "$root/wrong-passphrase" --decrypt "$root/message.gpg" \
    >"$root/wrong-passphrase.log" 2>&1 3<<'PASSPHRASE' || status=$?
deliberately incorrect public integration passphrase
PASSPHRASE
[ "$status" -ne 0 ]
[ ! -s "$root/wrong-passphrase" ]
gpg --no-options --batch --pinentry-mode loopback --passphrase-fd 3 \
    --output "$root/decrypted" --decrypt "$root/message.gpg" 3<<'PASSPHRASE'
gpg-vanity public integration passphrase
PASSPHRASE
cmp "$root/message" "$root/decrypted"

# Exercise binary serialization and its independent GnuPG parser as well.
"$binary" generate --uid 'Binary Fixture <binary@example.invalid>' --threads 1 \
    --no-armor --output "$root/binary" --quiet --passphrase-fd 3 3<<'PASSPHRASE'
gpg-vanity public integration passphrase
PASSPHRASE
for key in "$root"/binary/*.pgp; do "$binary" verify "$key"; done
echo 'GnuPG import, Git commit/tag signing, Curve25519 decrypt, armor/binary, permissions, CLI overrides, wrong-passphrase, SIGINT: passed'
