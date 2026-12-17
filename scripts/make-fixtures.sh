#!/usr/bin/env bash
# Generates TEST-ONLY kubeseal compatibility fixtures into tests/fixtures.
# Requires: openssl, docker, image "sealed-secrets:latest" (override with KUBESEAL_IMAGE).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FX="$ROOT/tests/fixtures"
IMAGE="${KUBESEAL_IMAGE:-sealed-secrets:latest}"
mkdir -p "$FX"
cd "$FX"

openssl genrsa -traditional -out key-pkcs1.pem 2048 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in key-pkcs1.pem -out key-pkcs8.pem
openssl req -x509 -new -key key-pkcs1.pem -sha256 -days 36500 -subj "/CN=webseal-test" -out cert.pem
openssl x509 -in cert.pem -pubkey -noout > pub-spki.pem

cat > plain.secret.yaml <<'EOF'
apiVersion: v1
kind: Secret
metadata:
  name: mysecret
  namespace: team-a
type: Opaque
stringData:
  username: admin
  password: s3cr3t!
data:
  blob: /+8A
EOF

for scope in strict namespace-wide cluster-wide; do
  docker run --rm -i -v "$FX:/fx:ro" --entrypoint kubeseal "$IMAGE" \
    --cert /fx/cert.pem --scope "$scope" --format yaml < plain.secret.yaml > "$scope.sealed.yaml"
done
echo "fixtures written to $FX"
