#!/usr/bin/env bash
# Usage: crosscheck.sh <sealed.yaml>
# Decrypts a SealedSecret (e.g. produced by webseal) with the TEST private key via real kubeseal
# and prints the resulting Secret. Proves controller-side compatibility.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <sealed.yaml>" >&2; exit 2; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FX="$ROOT/tests/fixtures"
IMAGE="${KUBESEAL_IMAGE:-sealed-secrets:latest}"
docker run --rm -i -v "$FX:/fx:ro" --entrypoint kubeseal "$IMAGE" \
  --recovery-unseal --recovery-private-key /fx/key-pkcs1.pem --format yaml < "$1"
