# webseal

**Encrypt Kubernetes Secrets into Sealed Secrets in your browser. Nothing leaves the page.**

[![CI](https://github.com/indyjonesnl/webseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/indyjonesnl/webseal/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## 👉 [Try it in 2 seconds](https://indyjonesnl.github.io/webseal/?demo)

One click generates a throwaway key pair in your tab, seals an example Secret, and lets you decrypt it again. No account, no install, no cluster.

![webseal sealing an example Secret with throwaway demo keys](docs/images/demo-sealed.png)

![webseal decrypting the sealed example back to the original values](docs/images/demo-decrypted.png)

webseal produces `SealedSecret` YAML for the [Bitnami Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) controller, using the browser's Web Crypto API. A CLI with the same crypto core is included.

## Why webseal

| | `kubeseal` CLI | Server-based web UIs | webseal |
| --- | --- | --- | --- |
| Where encryption runs | Your machine | Typically on a server, so the secret is sent to it | Your browser tab, or your machine via the CLI |
| Needs install | Yes (binary) | No | No for the web page; Node 20.19+ for the CLI |
| Needs cluster access | To fetch the certificate (`--fetch-cert`) | Depends on the tool | No; paste a public key or certificate |
| Network calls while sealing | None for the encryption itself (fetching a certificate needs the cluster) | Typically yes | None; the page's CSP sets `connect-src 'none'` |
| Check a SealedSecret against a private key | Not its main purpose | Depends on the tool | Yes: `validate` and `decrypt` |

`kubeseal` is the reference tool and webseal is not a replacement for it: webseal's output is checked against real `kubeseal` output in the test suite. webseal is useful when you want to seal a value without installing anything, or when you want to check a SealedSecret against a private key you hold.

## Quick start

### 1. Web demo (no cluster)

Open <https://indyjonesnl.github.io/webseal/?demo> and press the demo button. The demo keys (RSA-OAEP 2048, SHA-256) are generated in your tab on every click; nothing is committed or stored. The CLI can only use them through the page's two download links.

### 2. Your real cluster

Fetch the controller's public certificate (needs cluster access and `kubeseal`):

```sh
kubeseal --fetch-cert --controller-name=sealed-secrets --controller-namespace=kube-system > cert.pem
```

Open <https://indyjonesnl.github.io/webseal/>, paste the contents of `cert.pem` as the public key, edit the Secret, pick a scope and copy the SealedSecret. The page writes the public key into the address bar (`?pub=`) so you can bookmark it.

### 3. CLI

```sh
npx github:indyjonesnl/webseal seal secret.yaml --public-key cert.pem > sealed.yaml
npx github:indyjonesnl/webseal validate sealed.yaml --private-key key.pem
```

The `prepare` script builds the CLI on install. To try it on the test-only keys in this repo:

```sh
npx github:indyjonesnl/webseal seal tests/fixtures/plain.secret.yaml --public-key tests/fixtures/cert.pem > sealed.yaml
npx github:indyjonesnl/webseal validate sealed.yaml --private-key tests/fixtures/key-pkcs8.pem
```

(Run from a clone of this repository; the fixture keys are test-only.)

## Why it is safe to paste secrets here

You do not have to take our word for it; each point below can be checked.

- **No network calls.** All cryptography is Web Crypto (RSA-OAEP SHA-256 + AES-256-GCM). The page loads no third-party scripts.
- **Enforced by CSP.** `index.html` ships `default-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, with no inline script or style, so the browser blocks requests to anywhere else.
- **Nothing stored.** Secrets and private keys are never put in the URL, storage or console. Only the *public* key and the namespace can appear in the URL.
- **Small source.** About a thousand lines of TypeScript under `src/`, few runtime dependencies.
- **Tested against the real thing.** `npm test` checks output against real `kubeseal` output (fixtures in `tests/fixtures/`).
- **Verify in DevTools.** Open the Network tab, then seal something: no request is made after the page has loaded.
- **Self-host.** Do not want to trust our hosting? Build it yourself:

```sh
git clone https://github.com/indyjonesnl/webseal.git
cd webseal
npm ci
npm run build
# serve dist/ with any static file server
```

## AI agents

[AGENTS.md](AGENTS.md) tells coding agents how to use webseal safely. The key rule: use `validate`, which reports OK/FAIL per key without revealing values. `decrypt` prints plaintext secrets, which would end up in the agent's transcript, so agents should avoid it.

Example prompt to paste into your agent:

> Read AGENTS.md in the webseal repo. Seal `secret.yaml` with `--public-key cert.pem` into `sealed.yaml`, then run `validate sealed.yaml --private-key key.pem` and tell me whether every key is OK. Never run `decrypt` and never print key material.

## URL parameters

| Parameter | Value | Effect |
| --- | --- | --- |
| `pub` | base64url (RFC 4648, no padding) of the public key's PEM text | Pre-fills the public key. The page writes it for you as you paste a key. Raw PEM is rejected. |
| `ns` | A plain namespace string, e.g. `?ns=team-a` | Pre-fills the namespace of the example Secret. Mirrored from `metadata.namespace` as you edit. Invalid values are ignored with a notice. |
| `demo` | (no value) | Starts the one-click demo. The demo's public key is not written to `?pub=`. |

## CLI reference

```
webseal <seal|validate|decrypt> [file|-] [options]
```

| Command | What it does |
| --- | --- |
| `seal` | Encrypts a Secret into a SealedSecret (needs a public key or certificate). Default scope `strict`. |
| `validate` | Checks that every value decrypts; prints OK/FAIL per key. Exit 0 if all OK, 1 otherwise, 2 for usage errors. **Use this for agents and CI.** |
| `decrypt` | **Prints plaintext secrets** to stdout. Do not run it where output is logged or captured. |

| Option | Meaning |
| --- | --- |
| `--public-key <file>` | Public key or certificate file (env `WEBSEAL_PUBLIC_KEY`: file path or PEM) |
| `--private-key <file>` | Private key file (env `WEBSEAL_PRIVATE_KEY`: file path or PEM) |
| `--scope <scope>` | `strict`, `namespace-wide` or `cluster-wide`. `seal` defaults to `strict`; `validate`/`decrypt` default to the SealedSecret's annotations |
| `--json` | JSON output (`validate` only) |

Input is the file argument, or stdin when absent or `-`. Key material is never accepted as an argument value.

## Scopes

The scope is bound into the ciphertext, so it cannot be changed after sealing.

| Scope | Default | Meaning |
| --- | --- | --- |
| **strict** | yes | Bound to namespace **and** name. Can only be unsealed under exactly that namespace/name. |
| **namespace-wide** | | Bound to the namespace only; may be renamed within it. |
| **cluster-wide** | | Not bound to anything; can be unsealed under any name in any namespace. |

The example Secret uses `stringData`, so you enter plain values; `data` values must still be base64.

## Development

```sh
npm ci
npm test            # unit + interop tests (vitest), checked against real kubeseal output
npm run typecheck   # tsc --noEmit
npm run dev         # local web UI
npm run build       # web page to dist/
npm run build:cli   # CLI to dist-cli/cli.js
```

CI (`.github/workflows/ci.yml`) runs typecheck, tests, both builds and a CLI smoke test on Node 20, 22 and 24 for every push to `main` and every pull request. The workflow in `.github/workflows/pages.yml` publishes the page to GitHub Pages on every push to `main` (to host your own fork: **Settings > Pages > Source: GitHub Actions**).

The keys under `tests/fixtures/` are **test-only**, generated by `scripts/make-fixtures.sh`. Never use them for real secrets.

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
