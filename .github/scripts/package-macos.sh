#!/usr/bin/env bash
# Package the arm64 CLI built against the runner's Homebrew libraries.
set -euo pipefail

binary=${1:?usage: package-macos.sh BINARY ARCHIVE.tar.gz}
archive=${2:?usage: package-macos.sh BINARY ARCHIVE.tar.gz}
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
bundle="$work/gpg-vanity-macos-arm64"
mkdir -p "$bundle/lib" "$bundle/licenses" "$(dirname "$archive")" "$work/check"
install -m 755 "$binary" "$bundle/gpg-vanity"
install -m 644 LICENSE "$bundle/licenses/gpg-vanity"
lipo -verify_arch arm64 "$bundle/gpg-vanity"

dependencies() {
    otool -L "$1" | sed -nE 's/^[[:space:]]+(.*) \(compatibility version .*$/\1/p'
}

# Both dylibs depend only on Apple system libraries. Fail if their closure
# changes, so a successful build never silently retains a Homebrew-only path.
deps=$(dependencies "$binary")
while IFS= read -r dep; do
    case "$dep" in /usr/lib/*|/System/Library/*) continue ;; esac
    name=${dep##*/}
    case "$name" in
        libcrypto.*.dylib) formula=openssl@3; license=LICENSE.txt ;;
        libsodium.*.dylib) formula=libsodium; license=LICENSE ;;
        *) echo "Unexpected macOS dependency: $dep" >&2; exit 1 ;;
    esac
    prefix=$(brew --prefix "$formula")
    source="$dep"
    case "$dep" in @*) source="$prefix/lib/$name" ;; esac
    target="$bundle/lib/$name"
    install -m 755 "$source" "$target"
    install -m 644 "$prefix/$license" "$bundle/licenses/$formula"
    # otool -L lists the library's own ID before its imports.
    imports=$(dependencies "$target" | sed '1d')
    while IFS= read -r child; do
        case "$child" in ''|/usr/lib/*|/System/Library/*) ;; *)
            echo "Unexpected dependency of $name: $child" >&2; exit 1 ;;
        esac
    done <<< "$imports"
    install_name_tool -id "@loader_path/$name" "$target"
    codesign --force --sign - "$target"
    install_name_tool -change "$dep" "@executable_path/lib/$name" "$bundle/gpg-vanity"
done <<< "$deps"

codesign --force --sign - "$bundle/gpg-vanity"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$work" gpg-vanity-macos-arm64
tar -xzf "$archive" -C "$work/check"
unpacked="$work/check/gpg-vanity-macos-arm64"
codesign --verify --strict "$unpacked/gpg-vanity"
for lib in "$unpacked"/lib/*.dylib; do codesign --verify --strict "$lib"; done
"$unpacked/gpg-vanity" --version
