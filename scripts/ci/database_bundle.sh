#!/usr/bin/env bash
set -euo pipefail
umask 077
case "${1:-}" in
    save|load|encrypt-native|save-mapless|load-mapless) stage=${RUNNER_TEMP:?} ;;
    authenticate|import-verified) stage=$(dirname -- "${3:?private output path required}") ;;
    *) exit 2 ;;
esac
work=$(mktemp -d "$stage/qualified-db.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir "$GNUPGHOME"
passphrase=${PASSPHRASE:-}
unset PASSPHRASE
gpg=(gpg --no-options --batch --no-symkey-cache --pinentry-mode loopback --passphrase-fd 3)

authenticate() {
    : "${passphrase:?missing database cache passphrase}"
    "${gpg[@]}" --status-fd 4 --output "$work/bundle.tar" --decrypt "$1" \
        3<<<"$passphrase" 4>"$work/status"
    grep -q '^\[GNUPG:\] NEED_PASSPHRASE_SYM ' "$work/status"
    grep -qx '\[GNUPG:\] GOODMDC' "$work/status"
    grep -qx '\[GNUPG:\] DECRYPTION_OKAY' "$work/status"
}

encrypt() {
    : "${passphrase:?missing cache passphrase}"
    "${gpg[@]}" --rfc4880 --cipher-algo AES256 --force-mdc --compress-algo none \
        --output "$1" --symmetric 3<<<"$passphrase"
}

import_verified() {
    # Callers must authenticate the entire bundle before Docker sees any archive bytes.
    if [[ -e "$2" || -L "$2" ]]; then echo "Database receipt destination already exists" >&2; return 1; fi
    python3 scripts/ci/database_bundle.py unpack-receipt "$1" "$work/producer.json"
    tar -xOf "$1" image.tar.zst | zstd -dq -o "$work/image.tar"
    python3 scripts/ci/database_bundle.py load-archive "$work/image.tar" "$work/producer.json" "$work/local.json"
    ln -T -- "$work/local.json" "$2"
}

case "$1" in
    save)
        : "${passphrase:?missing database cache passphrase}"
        cp -- "${2:?qualification receipt required}" "$work/receipt.json"
        image_id=$(jq -er '.image_id' "$work/receipt.json")
        # An ID-only save carries no installation-specific tag to a different host.
        docker image save "$image_id" | zstd -q -T2 -2 -o "$work/image.tar.zst"
        printf '%s\n' "$CACHE_KEY" > "$work/cache-key"
        tar -C "$work" -cf - cache-key receipt.json image.tar.zst |
            encrypt "$RUNNER_TEMP/vardrsec-database.gpg"
        ;;
    save-mapless|load-mapless)
        store=mapless-build-cache
        archive="$stage/$store.gpg"
        reserve=$((2 * 1024**3))
        available=$(df -B1 --output=avail "$stage" | tail -1)
        if [[ $1 == save-mapless ]]; then
            bytes=$(du -sb "$stage/$store" | cut -f1)
            if (( bytes > 4*1024**3 || available < bytes + reserve + 4*1024**2 )); then
                echo "Mapless cache ($bytes bytes) exceeds the export or free-space budget." >&2
                exit 1
            fi
            tar -C "$stage" -cf - "$store/index.json" "$store/oci-layout" "$store/blobs/sha256" |
                encrypt "$work/layers.gpg"
            mv -- "$work/layers.gpg" "$archive"
            echo "Encrypted $(stat -c %s "$archive") bytes in ${SECONDS}s."
        else
            bytes=$(stat -c %s "$archive")
            if (( bytes > 4*1024**3 + 4*1024**2 || available < 2*bytes + reserve )); then
                echo "Mapless cache ($bytes bytes) exceeds the restore or free-space budget." >&2
                exit 1
            fi
            authenticate "$archive"
            python3 scripts/ci/native_cache.py unpack "$work/bundle.tar" "$work" "$store"
            mv -T -- "$work/$store" "$stage/$store"
            echo "Restored $bytes authenticated bytes in ${SECONDS}s."
        fi
        ;;
    encrypt-native) encrypt "$RUNNER_TEMP/vardrsec-native.gpg" ;;
    load)
        receipt="$RUNNER_TEMP/qualified-database.json"
        authenticate "$RUNNER_TEMP/vardrsec-database.gpg"
        import_verified "$work/bundle.tar" "$receipt"
        echo "VARDRSEC_DATABASE_RECEIPT=$receipt" >> "$GITHUB_ENV"
        ;;
    authenticate)
        authenticate "$2"
        ln -T -- "$work/bundle.tar" "$3"
        ;;
    import-verified) import_verified "$2" "$3" ;;
esac
