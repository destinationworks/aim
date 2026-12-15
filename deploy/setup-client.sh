#!/usr/bin/env bash
# Configure the AIM client (`aim`) on a Linux or macOS machine.
#
# Usage:
#   ./deploy/setup-client.sh /path/to/ca.crt /path/to/<host>.key [https://aim.example.internal:11460/aim] [--crypto-policy pqc|cnsa2-strict|legacy-compat] [--client-cert PATH --client-key PATH] [--trust-manifest PATH --trust-pub PATH]
set -euo pipefail
umask 077

if [[ $# -lt 2 ]]; then
    echo "Usage: $0 <path-to-ca.crt> <path-to-host.key> [https://aim.example.internal:11460/aim] [--crypto-policy pqc|cnsa2-strict|legacy-compat] [--client-cert PATH --client-key PATH] [--trust-manifest PATH --trust-pub PATH]" >&2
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
TRUST_MANIFEST_SRC=""
TRUST_PUB_SRC=""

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
        --trust-manifest)
            TRUST_MANIFEST_SRC="$2"
            shift 2
            ;;
        --trust-pub)
            TRUST_PUB_SRC="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

CRYPTO_POLICY="$(printf '%s' "$CRYPTO_POLICY" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]')"
case "$CRYPTO_POLICY" in
    pqc|cnsa2-strict|cnsa2|legacy-compat|compat) ;;
    *)
        echo "ERROR: unsupported crypto_policy '$CRYPTO_POLICY' (expected pqc, cnsa2-strict, or legacy-compat)" >&2
        exit 1
        ;;
esac

CA_DIR="$(dirname "$CA_SRC")"
EXPLICIT_TRUST_FILES=0
if [[ -n "$TRUST_MANIFEST_SRC" || -n "$TRUST_PUB_SRC" ]]; then
    if [[ -z "$TRUST_MANIFEST_SRC" || -z "$TRUST_PUB_SRC" ]]; then
        echo "ERROR: --trust-manifest and --trust-pub must be provided together" >&2
        exit 1
    fi
    EXPLICIT_TRUST_FILES=1
else
    TRUST_MANIFEST_SRC="$CA_DIR/ca-trust-manifest.json"
    TRUST_PUB_SRC="$CA_DIR/ca-trust-signing.pub.json"
fi

CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/aim"
install -d -m 0700 "$CONF_DIR"
install -m 0644 "$CA_SRC" "$CONF_DIR/ca.crt"

if [[ -f "$TRUST_MANIFEST_SRC" && -f "$TRUST_PUB_SRC" ]]; then
    install -m 0644 "$TRUST_MANIFEST_SRC" "$CONF_DIR/ca-trust-manifest.json"
    install -m 0644 "$TRUST_PUB_SRC" "$CONF_DIR/ca-trust-signing.pub.json"
elif [[ "$EXPLICIT_TRUST_FILES" -eq 1 || -e "$TRUST_MANIFEST_SRC" || -e "$TRUST_PUB_SRC" ]]; then
    echo "ERROR: incomplete or missing dual-signed trust manifest files ($TRUST_MANIFEST_SRC, $TRUST_PUB_SRC)" >&2
    exit 1
elif [[ "$CRYPTO_POLICY" == "cnsa2-strict" || "$CRYPTO_POLICY" == "cnsa2" ]]; then
    echo "ERROR: $CRYPTO_POLICY requires ca-trust-manifest.json and ca-trust-signing.pub.json next to $CA_SRC (or pass --trust-manifest / --trust-pub)" >&2
    exit 1
fi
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
    ${MTLS_ARGS[@]+"${MTLS_ARGS[@]}"}

"$AIM_BIN" health
"$AIM_BIN" status
