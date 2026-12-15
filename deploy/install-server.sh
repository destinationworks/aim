#!/usr/bin/env bash
# Build and install the AIM hub (`aim-server` + `aim`) on a Linux host.
#
# Usage:
#   ./deploy/install-server.sh --san aim.example.internal --san 10.0.0.10 --host workstation --host macbook [--mtls]
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SANS=()
HOSTS=()
LISTEN="${AIM_LISTEN:-0.0.0.0:11460}"
CA_ALG="${AIM_CA_ALG:-ml-dsa-87}"
CRYPTO_POLICY="${AIM_CRYPTO_POLICY:-pqc}"
ENABLE_MTLS="${AIM_MTLS:-0}"
CLIENT_CA_CERT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --san)
            SANS+=("$2")
            shift 2
            ;;
        --host)
            HOSTS+=("$2")
            shift 2
            ;;
        --listen)
            LISTEN="$2"
            shift 2
            ;;
        --alg)
            CA_ALG="$2"
            shift 2
            ;;
        --crypto-policy)
            CRYPTO_POLICY="$2"
            shift 2
            ;;
        --mtls)
            ENABLE_MTLS=1
            shift
            ;;
        --client-ca-cert)
            CLIENT_CA_CERT="$2"
            ENABLE_MTLS=1
            shift 2
            ;;
        *)
            echo "Usage: $0 [--san <DNS_OR_IP>]... [--host <HOST_NAME>]... [--listen <ADDR:PORT>] [--alg ml-dsa-87|ecdsa-p384] [--crypto-policy pqc|cnsa2-strict|legacy-compat] [--mtls] [--client-ca-cert PATH]" >&2
            exit 1
            ;;
    esac
done

if [[ ${#SANS[@]} -eq 0 ]]; then
    SANS=("aim.example.internal")
fi

echo "==> Building release binaries (aim-server, aim)..."
cargo build --release --locked --manifest-path "$REPO_DIR/Cargo.toml"

sudo install -m 0755 "$REPO_DIR/target/release/aim-server" /usr/local/bin/aim-server
sudo install -m 0755 "$REPO_DIR/target/release/aim" /usr/local/bin/aim

if ! id -u aim >/dev/null 2>&1; then
    sudo useradd --system --home-dir /var/lib/aim --create-home --shell /usr/sbin/nologin aim
fi

sudo install -d -m 2750 -o root -g aim /etc/aim
sudo install -d -m 0700 -o root -g root /etc/aim/ca-private
sudo install -d -m 0700 -o root -g root /etc/aim/client-keys
sudo install -d -m 0700 -o aim -g aim /var/lib/aim

# Migrate legacy /etc/aim/ca.key into root-only /etc/aim/ca-private/ca.key if present.
if sudo test -f /etc/aim/ca.key && ! sudo test -f /etc/aim/ca-private/ca.key; then
    sudo mv /etc/aim/ca.key /etc/aim/ca-private/ca.key
    sudo chown root:root /etc/aim/ca-private/ca.key
    sudo chmod 0600 /etc/aim/ca-private/ca.key
fi

if ! sudo test -f /etc/aim/ca.crt || ! sudo test -f /etc/aim/ca-private/ca.key; then
    echo "==> Initializing AIM private CA ($CA_ALG)..."
    sudo /usr/local/bin/aim-server init-ca \
        --ca-cert /etc/aim/ca.crt \
        --ca-key /etc/aim/ca-private/ca.key \
        --alg "$CA_ALG"
    sudo chown root:aim /etc/aim/ca.crt
    sudo chmod 0644 /etc/aim/ca.crt
    sudo chown root:root /etc/aim/ca-private/ca.key
    sudo chmod 0600 /etc/aim/ca-private/ca.key
fi

if ! sudo test -f /etc/aim/server.crt || ! sudo test -f /etc/aim/server.key; then
    echo "==> Issuing server TLS certificate..."
    SAN_ARGS=()
    for s in "${SANS[@]}"; do
        SAN_ARGS+=(--san "$s")
    done
    sudo /usr/local/bin/aim-server init-cert \
        --ca-cert /etc/aim/ca.crt \
        --ca-key /etc/aim/ca-private/ca.key \
        --cert /etc/aim/server.crt \
        --key /etc/aim/server.key \
        "${SAN_ARGS[@]}"
    sudo chown root:aim /etc/aim/server.crt
    sudo chmod 0644 /etc/aim/server.crt
    sudo chown aim:aim /etc/aim/server.key
    sudo chmod 0600 /etc/aim/server.key
fi

EXISTING_POLICY=""
if sudo test -f /etc/aim/server.toml && ! sudo test -L /etc/aim/server.toml; then
    EXISTING_POLICY="$(sudo awk -F= '/^[[:space:]]*crypto_policy[[:space:]]*=/{sub(/#.*/, "", $2); gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' /etc/aim/server.toml)"
fi
MANIFEST_POLICY="${EXISTING_POLICY:-$CRYPTO_POLICY}"

if ! sudo test -f /etc/aim/ca-trust-manifest.json || ! sudo test -f /etc/aim/ca-trust-signing.pub.json; then
    echo "==> Issuing dual-signed (ML-DSA-87 + SLH-DSA) CA trust manifest ($MANIFEST_POLICY)..."
    sudo /usr/local/bin/aim-server init-trust-manifest \
        --ca-cert /etc/aim/ca.crt \
        --server-cert /etc/aim/server.crt \
        --crypto-policy "$MANIFEST_POLICY" \
        --signing-key /etc/aim/ca-private/ca-trust-signing.key.json \
        --public-bundle /etc/aim/ca-trust-signing.pub.json \
        --manifest /etc/aim/ca-trust-manifest.json \
        --force
    sudo chown root:root /etc/aim/ca-private/ca-trust-signing.key.json
    sudo chmod 0600 /etc/aim/ca-private/ca-trust-signing.key.json
    sudo chown root:aim /etc/aim/ca-trust-signing.pub.json /etc/aim/ca-trust-manifest.json
    sudo chmod 0644 /etc/aim/ca-trust-signing.pub.json /etc/aim/ca-trust-manifest.json
fi

if sudo test -L /etc/aim/server.toml; then
    echo "ERROR: refusing symlinked server config /etc/aim/server.toml" >&2
    exit 1
fi

if ! sudo test -f /etc/aim/server.toml; then
    echo "==> Writing /etc/aim/server.toml (crypto_policy=$CRYPTO_POLICY)..."
    INIT_CONFIG_ARGS=(
        --config /etc/aim/server.toml
        --listen "$LISTEN"
        --data-dir /var/lib/aim
        --tls-cert /etc/aim/server.crt
        --tls-key /etc/aim/server.key
        --crypto-policy "$CRYPTO_POLICY"
    )
    if [[ "$ENABLE_MTLS" -eq 1 ]]; then
        MTLS_CA="${CLIENT_CA_CERT:-/etc/aim/ca.crt}"
        INIT_CONFIG_ARGS+=(--client-ca-cert "$MTLS_CA")
    fi
    sudo /usr/local/bin/aim-server init-config "${INIT_CONFIG_ARGS[@]}"
fi

# Keep the non-secret key-hash configuration readable by the service group,
# while ensuring root can administer it and the daemon cannot replace it.
sudo chown root:aim /etc/aim/server.toml
sudo chmod 0640 /etc/aim/server.toml

SERVER_POLICY="$(sudo awk -F= '/^[[:space:]]*crypto_policy[[:space:]]*=/{sub(/#.*/, "", $2); gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' /etc/aim/server.toml)"
if [[ -z "$SERVER_POLICY" ]]; then
    SERVER_POLICY="$CRYPTO_POLICY"
fi

echo "==> Verifying dual-signed CA + server trust manifest ($SERVER_POLICY)..."
sudo /usr/local/bin/aim-server verify-trust-manifest \
    --manifest /etc/aim/ca-trust-manifest.json \
    --public-bundle /etc/aim/ca-trust-signing.pub.json \
    --ca-cert /etc/aim/ca.crt \
    --server-cert /etc/aim/server.crt \
    --crypto-policy "$SERVER_POLICY" >/dev/null

CONFIGURED_CLIENT_CA="$(sudo awk -F= '/^[[:space:]]*client_ca_cert[[:space:]]*=/{sub(/#.*/, "", $2); gsub(/["'\''[:space:]]/, "", $2); print $2; exit}' /etc/aim/server.toml)"

for h in "${HOSTS[@]}"; do
    KEY_PATH="/etc/aim/client-keys/${h}.key"
    if ! sudo test -f "$KEY_PATH"; then
        echo "==> Generating client key for host '$h'..."
        sudo /usr/local/bin/aim-server keygen \
            --config /etc/aim/server.toml \
            --host "$h" \
            --out-key "$KEY_PATH" >/dev/null
        sudo chown root:root "$KEY_PATH"
        sudo chmod 0600 "$KEY_PATH"
    fi
    if [[ -n "$CONFIGURED_CLIENT_CA" ]]; then
        CLIENT_CERT_PATH="/etc/aim/client-keys/${h}.client.crt"
        CLIENT_KEY_PATH="/etc/aim/client-keys/${h}.client.key"
        if ! sudo test -f "$CLIENT_CERT_PATH" || ! sudo test -f "$CLIENT_KEY_PATH"; then
            echo "==> Generating mTLS client certificate for host '$h'..."
            sudo /usr/local/bin/aim-server init-client-cert \
                --ca-cert /etc/aim/ca.crt \
                --ca-key /etc/aim/ca-private/ca.key \
                --cert "$CLIENT_CERT_PATH" \
                --key "$CLIENT_KEY_PATH" \
                --host "$h"
            sudo chown root:root "$CLIENT_CERT_PATH" "$CLIENT_KEY_PATH"
            sudo chmod 0644 "$CLIENT_CERT_PATH"
            sudo chmod 0600 "$CLIENT_KEY_PATH"
        fi
    fi
done

sudo install -m 0644 "$SCRIPT_DIR/aim-server.service" /etc/systemd/system/aim-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now aim-server.service
sudo systemctl restart aim-server.service

HEALTH_URL="$(sudo /usr/local/bin/aim-server health-url \
    --config /etc/aim/server.toml \
    --host "${SANS[0]}")"

HEALTH_TMP="$(mktemp -d)"
chmod 0700 "$HEALTH_TMP"
trap 'rm -rf "$HEALTH_TMP"' EXIT
ME_UID="$(id -u)"
ME_GID="$(id -g)"
sudo install -m 0644 -o "$ME_UID" -g "$ME_GID" /etc/aim/ca.crt "$HEALTH_TMP/ca.crt"
sudo install -m 0644 -o "$ME_UID" -g "$ME_GID" /etc/aim/ca-trust-manifest.json "$HEALTH_TMP/ca-trust-manifest.json"
sudo install -m 0644 -o "$ME_UID" -g "$ME_GID" /etc/aim/ca-trust-signing.pub.json "$HEALTH_TMP/ca-trust-signing.pub.json"

HEALTH_MTLS_ARGS=()
if [[ -n "$CONFIGURED_CLIENT_CA" ]]; then
    if ! sudo test -f /etc/aim/ca-private/health-client.crt || ! sudo test -f /etc/aim/ca-private/health-client.key; then
        sudo /usr/local/bin/aim-server init-client-cert \
            --ca-cert /etc/aim/ca.crt \
            --ca-key /etc/aim/ca-private/ca.key \
            --cert /etc/aim/ca-private/health-client.crt \
            --key /etc/aim/ca-private/health-client.key \
            --host healthcheck
        sudo chown root:root /etc/aim/ca-private/health-client.crt /etc/aim/ca-private/health-client.key
        sudo chmod 0644 /etc/aim/ca-private/health-client.crt
        sudo chmod 0600 /etc/aim/ca-private/health-client.key
    fi
    sudo install -m 0644 -o "$ME_UID" -g "$ME_GID" /etc/aim/ca-private/health-client.crt "$HEALTH_TMP/client.crt"
    sudo install -m 0600 -o "$ME_UID" -g "$ME_GID" /etc/aim/ca-private/health-client.key "$HEALTH_TMP/client.key"
    HEALTH_MTLS_ARGS=(--client-cert "$HEALTH_TMP/client.crt" --client-key "$HEALTH_TMP/client.key")
fi

HEALTH_OK=0
for _ in {1..20}; do
    if AIM_CONFIG="$HEALTH_TMP/config.toml" /usr/local/bin/aim \
        --url "$HEALTH_URL" \
        --ca-cert "$HEALTH_TMP/ca.crt" \
        health \
        --crypto-policy "$SERVER_POLICY" \
        "${HEALTH_MTLS_ARGS[@]}" >/dev/null 2>&1; then
        HEALTH_OK=1
        break
    fi
    sleep 0.25
done

if [[ "$HEALTH_OK" -ne 1 ]]; then
    echo "ERROR: AIM hub health check failed at $HEALTH_URL" >&2
    sudo systemctl status --no-pager aim-server.service >&2 || true
    exit 1
fi

echo "==> aim-server.service status:"
sudo systemctl status --no-pager aim-server.service | head -n 12
