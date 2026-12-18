# Agent guide

## Commands

- `npm ci` install (also builds the CLI via `prepare`)
- `npm test` run tests
- `npm run build` build web page to `dist/`
- `npm run build:cli` build CLI to `dist-cli/cli.js`
- `npx github:indyjonesnl/webseal#v0.1.0 <seal|validate|decrypt> [file|-] [--public-key f] [--private-key f] [--scope s] [--json]`

## Key handling rules

- Pass keys as file paths or via `WEBSEAL_PUBLIC_KEY` / `WEBSEAL_PRIVATE_KEY`; never inline key material in arguments, logs, URLs or commits.
- Never print or log private keys or decrypted values.
- Only `tests/fixtures/` keys (test-only) may be committed.
- No network calls or runtime third-party scripts; Web Crypto only.

## Prefer `validate`

Use `validate` to check a SealedSecret: it reports OK/FAIL per key without revealing values. `decrypt` prints secrets into the transcript; avoid it.

## Demo

Live demo (throwaway keys generated in the visitor's tab): https://indyjonesnl.github.io/webseal/?demo
