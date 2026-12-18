# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately. Open the repository's **Security** tab on GitHub and choose **Report a vulnerability**. Do not open a public issue for security problems.

## Supported versions

Only the latest `main` and the latest release are supported.

## Threat model

### What webseal protects

- Secret values and private keys never leave the browser tab or the CLI process.
- webseal makes no network requests and uses no storage (no cookies, localStorage or similar). The page's Content-Security-Policy blocks outbound connections.

### What webseal does not protect against

- A compromised browser or a malicious browser extension.
- A tampered copy of the site or CLI. Only use a copy you trust.
- Weak keys. webseal encrypts to the public key you supply.
- Pasting secrets into a page hosted by someone else. Only enter secrets into a copy of webseal you trust, or use the CLI.
