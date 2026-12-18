# webseal

**Encrypt Kubernetes Secrets into Sealed Secrets in your browser. Secrets and private keys are never sent anywhere.**

[![CI](https://github.com/indyjonesnl/webseal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/indyjonesnl/webseal/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## 👉 [Try it in 2 seconds](https://indyjonesnl.github.io/webseal/?demo)

Opening the link generates a throwaway key pair in your tab and seals an example Secret, with no button press needed; you can then decrypt it again. No account, no install, no cluster.

![webseal sealing an example Secret with throwaway demo keys](docs/images/demo-sealed.png)

webseal produces `SealedSecret` YAML for the [Bitnami Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets) controller, using the browser's Web Crypto API. A CLI with the same crypto core is included.

## Screenshots

Each screenshot uses throwaway demo keys that existed only in that browser tab.

**Validate** checks every value against the private key and shows OK or FAILED per key, without revealing any value:

![Validate: one OK line per key in the SealedSecret](docs/images/demo-validated.png)

**Decrypt** turns the SealedSecret back into a plain Secret:

![Decrypt: the sealed example back as a Secret with the original values](docs/images/demo-decrypted.png)

Before any key is entered, the page says which key each action needs and keeps the buttons disabled:

![Start screen: Seal, Validate and Decrypt disabled, with a line naming the missing keys](docs/images/start.png)

It follows the system light or dark setting and works on a phone-width screen:

![Dark theme](docs/images/demo-dark.png)

![Phone-width layout](docs/images/demo-mobile.png)

## Why webseal

`kubeseal` is the reference tool for Sealed Secrets, and webseal is not a replacement for it: webseal decrypts real `kubeseal` output and matches its layout in tests. Roughly, when to use which:

- **`kubeseal`**: you already have it installed and access to the cluster, and want the official tool.
- **webseal in the browser**: you want to seal a value without installing anything, using a public key or certificate you paste in.
- **webseal CLI**: you want `seal` and `validate` in scripts, CI or an AI agent (needs Node 20.19+), with keys passed as files or environment variables.

## Quick start

### 1. Web demo (no cluster)

Open <https://indyjonesnl.github.io/webseal/?demo> and the demo starts by itself: it generates throwaway keys (RSA-OAEP 2048, SHA-256) in your tab and seals an example Secret. Nothing is committed or stored. Download links for the demo keys let you try them with the CLI too.

### 2. Your real cluster

Fetch the controller's public certificate (needs cluster access and `kubeseal`):

```sh
kubeseal --fetch-cert > cert.pem
```

Add `--controller-name` / `--controller-namespace` if your controller is not `sealed-secrets-controller` in `kube-system`.

Open <https://indyjonesnl.github.io/webseal/>, paste the contents of `cert.pem` as the public key, edit the Secret, pick a scope and copy the SealedSecret. The page writes the public key into the address bar (`?pub=`) so you can bookmark it.

### 3. CLI

```sh
npx github:indyjonesnl/webseal seal secret.yaml --public-key cert.pem > sealed.yaml
npx github:indyjonesnl/webseal validate sealed.yaml --private-key key.pem
```

The `prepare` script builds the CLI on install. To try it on the test-only keys in this repo, run this from a clone (the fixture keys are test-only):

```sh
npm ci && npm run build:cli
node dist-cli/cli.js seal tests/fixtures/plain.secret.yaml --public-key tests/fixtures/cert.pem > sealed.yaml
node dist-cli/cli.js validate sealed.yaml --private-key tests/fixtures/key-pkcs8.pem
```

## Why it is safe to paste secrets here

You do not have to take our word for it; each point below can be checked.

- **No network calls.** All cryptography is Web Crypto (RSA-OAEP SHA-256 + AES-256-GCM). The page loads no third-party scripts.
- **Enforced by CSP.** `index.html` ships `default-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, with no inline script or style, so the browser blocks requests to anywhere else.
- **Nothing stored.** Secrets and private keys are never put in the URL, storage or console. Only the *public* key and the namespace can appear in the URL. Because `?pub` and `?ns` are part of the URL, they do reach the host (GitHub Pages) when a bookmark is opened.
- **Small source.** About a thousand lines of TypeScript under `src/` (tests are separate, in `tests/`), one runtime dependency (`yaml`).
- **Tested against the real thing.** `npm test` decrypts real `kubeseal` output and matches its layout (fixtures in `tests/fixtures/`).
- **Verify in DevTools.** Open the Network tab and seal something: you should see no network requests after the page loads.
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
| `demo` | (no value) | Starts the demo automatically on load. `?demo=0` and `?demo=false` disable it. The demo's public key is not written to `?pub=`. |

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
npm test            # unit + interop tests (vitest), including real kubeseal output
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
