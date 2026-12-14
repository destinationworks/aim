#!/usr/bin/env bash
# Configure the AIM client (`aim`) on a Linux or macOS machine.
#
# Usage:
#   ./deploy/setup-client.sh /path/to/ca.crt /path/to/<host>.key [https://aim.example.internal:11460/aim] [--crypto-policy pqc|cnsa2-strict|legacy-compat] [--client-cert PATH --client-key PATH]
set -euo pipefail
umask 077

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <path-to-ca.crt> <path-to-host.key> [https://aim.example.internal:11460/aim] [--crypto-policy pqc|cnsa2-strict|legacy-compat] [--client-cert PATH --client-key PATH]" >&2
    exit 1
fi

CA_SRC="$1"
KEY_SRC="$2"
shift 2

AIM_URL="https://aim.example.internal:11460/aim"
if [[ $# -gt 0 && "${1:-}" != --* ]]; then
    AIM_URL="$1"
    shift
fi

CRYPTO_POLICY="${AIM_CRYPTO_POLICY:-pqc}"
CLIENT_CERT_SRC=""
CLIENT_KEY_SRC=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --crypto-policy)
            CRYPTO_POLICY="$2"
            shift 2
            ;;
        --client-cert)
            CLIENT_CERT_SRC="$2"
            shift 2
            ;;
        --client-key)
            CLIENT_KEY_SRC="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/aim"
install -d -m 0700 "$CONF_DIR"
install -m 0644 "$CA_SRC" "$CONF_DIR/ca.crt"
KEY_DEST="$CONF_DIR/host.key"
if [[ "$KEY_SRC" == *.sealed ]]; then
    KEY_DEST="$CONF_DIR/host.key.sealed"
fi
install -m 0600 "$KEY_SRC" "$KEY_DEST"

MTLS_ARGS=()
if [[ -n "$CLIENT_CERT_SRC" || -n "$CLIENT_KEY_SRC" ]]; then
    if [[ -z "$CLIENT_CERT_SRC" || -z "$CLIENT_KEY_SRC" ]]; then
        echo "ERROR: --client-cert and --client-key must be provided together" >&2
        exit 1
    fi
    install -m 0644 "$CLIENT_CERT_SRC" "$CONF_DIR/client.crt"
    install -m 0600 "$CLIENT_KEY_SRC" "$CONF_DIR/client.key"
    MTLS_ARGS=(--client-cert "$CONF_DIR/client.crt" --client-key "$CONF_DIR/client.key")
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -f "$REPO_DIR/Cargo.toml" ]]; then
    cargo build --release --locked --manifest-path "$REPO_DIR/Cargo.toml" -p aim
    install -d -m 0755 "$HOME/.local/bin"
    install -m 0755 "$REPO_DIR/target/release/aim" "$HOME/.local/bin/aim"
    AIM_BIN="$HOME/.local/bin/aim"
elif command -v aim >/dev/null 2>&1; then
    AIM_BIN="$(command -v aim)"
else
    echo "error: aim binary not found and Cargo workspace not present" >&2
    exit 1
fi

"$AIM_BIN" init --force \
    --url "$AIM_URL" \
    --ca-cert "$CONF_DIR/ca.crt" \
    --key-file "$KEY_DEST" \
    --crypto-policy "$CRYPTO_POLICY" \
    "${MTLS_ARGS[@]}"

"$AIM_BIN" health
"$AIM_BIN" status
