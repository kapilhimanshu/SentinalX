#!/usr/bin/env bash
# SentinalX — Production Mutual TLS (mTLS) Certificate Authority & Endpoint Cert Generator
set -euo pipefail

OUT_DIR="${1:-./certs}"
DEVICE_NAME="${2:-endpoint-linux-01}"
DOMAIN="${3:-app.yourdomain.com}"

mkdir -p "$OUT_DIR"

# 1. Generate SentinalX Root CA (keep ca.key offline / in HSM!)
if [ ! -f "$OUT_DIR/ca.key" ]; then
  openssl genrsa -out "$OUT_DIR/ca.key" 4096
  openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days 3650 \
    -subj "/C=IN/O=SentinalX Security/CN=SentinalX Root mTLS CA" \
    -out "$OUT_DIR/ca.crt"
fi

# 2. Generate Per-Endpoint Client Certificate + Combined Identity PEM (for Rust reqwest/rustls)
openssl genrsa -out "$OUT_DIR/${DEVICE_NAME}.key" 2048
openssl req -new -key "$OUT_DIR/${DEVICE_NAME}.key" \
  -subj "/C=IN/O=SentinalX Endpoint/CN=${DEVICE_NAME}" \
  -out "$OUT_DIR/${DEVICE_NAME}.csr"

openssl x509 -req -in "$OUT_DIR/${DEVICE_NAME}.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/${DEVICE_NAME}.crt" -days 365 -sha256

# Combine cert + PKCS#8 private key into single mTLS identity PEM for sentinalx-agent
cat "$OUT_DIR/${DEVICE_NAME}.crt" "$OUT_DIR/${DEVICE_NAME}.key" > "$OUT_DIR/${DEVICE_NAME}-identity.pem"
chmod 600 "$OUT_DIR/${DEVICE_NAME}.key" "$OUT_DIR/${DEVICE_NAME}-identity.pem"

FINGERPRINT=$(openssl x509 -in "$OUT_DIR/${DEVICE_NAME}.crt" -noout -fingerprint -sha256 | cut -d= -f2)

echo "================================================================="
echo "mTLS Certificates Ready in: $OUT_DIR"
echo "  CA Cert (upload to Nginx): $OUT_DIR/ca.crt"
echo "  Agent Identity PEM:        $OUT_DIR/${DEVICE_NAME}-identity.pem"
echo "  SHA-256 Fingerprint:       $FINGERPRINT"
echo "================================================================="
