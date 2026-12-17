import { seal, validate, decrypt, requirements, checkPair, type Action } from '../core/actions';
import { scopeFromAnnotations, type Scope } from '../core/scope';
import { parseSingleResource } from '../core/secret';
import { parseAllDocuments } from 'yaml';
import { PRIVATE_KEY_RE, isValidNamespace, readNsFromUrl, readPubFromUrl, writeNsToUrl, writePubToUrl } from './url';
import { exampleSecret } from './example';

const ACTIONS: Action[] = ['seal', 'validate', 'decrypt'];

function detectScope(yaml: string): Scope | null {
  try {
    const res = parseSingleResource(yaml, 'SealedSecret');
    return scopeFromAnnotations(res?.metadata?.annotations);
  } catch {
    return null;
  }
}

/** undefined: YAML did not parse (leave URL alone); null: parsed but no valid namespace. */
function namespaceOf(yaml: string): string | null | undefined {
  try {
    const doc = parseAllDocuments(yaml)[0];
    if (!doc) return null;
    if (doc.errors.length) return undefined;
    const m = doc.toJS();
    const ns = m && typeof m === 'object' && !Array.isArray(m) ? m.metadata?.namespace : undefined;
    return typeof ns === 'string' && isValidNamespace(ns) ? ns : null;
  } catch {
    return undefined;
  }
}

export function init(root: Document): void {
  const el = <T extends HTMLElement>(id: string) => root.getElementById(id) as T;
  const pub = el<HTMLTextAreaElement>('pub');
  const priv = el<HTMLTextAreaElement>('priv');
  const input = el<HTMLTextAreaElement>('input');
  const output = el<HTMLTextAreaElement>('output');
  const status = el<HTMLElement>('status');
  const buttons: Record<Action, HTMLButtonElement> = {
    seal: el('btn-seal'),
    validate: el('btn-validate'),
    decrypt: el('btn-decrypt'),
  };
  const radios = Array.from(root.querySelectorAll<HTMLInputElement>('input[name=scope]'));
  const win = root.defaultView!;
  let pairToken = 0;
  let pairWarning = '';
  let notice = '';
  let privInPubWarning = '';
  let result = '';
  let resultError = false;
  let runToken = 0;
  let lastDetected: Scope | null = null;

  const scope = (): Scope => (radios.find((r) => r.checked)?.value as Scope) ?? 'strict';
  const setStatus = (msg: string, isError = false) => {
    status.textContent = msg;
    status.classList.toggle('error', isError);
  };

  const state = () => ({ publicKey: pub.value.trim(), privateKey: priv.value.trim(), input: input.value.trim() });

  function refresh() {
    const s = state();
    const needs: string[] = [];
    for (const a of ACTIONS) {
      const { missing } = requirements(a, s);
      buttons[a].disabled = missing.length > 0;
      if (missing.length) needs.push(`${a[0].toUpperCase()}${a.slice(1)} needs: ${missing.join(', ')}`);
    }
    const parts = [result, notice, privInPubWarning, pairWarning, needs.join(' · ')].filter(Boolean);
    setStatus(parts.join('\n'), resultError || Boolean(pairWarning) || Boolean(privInPubWarning));
  }

  function invalidate() {
    runToken++;
    output.value = '';
    result = '';
    resultError = false;
  }

  function setResult(msg: string, isError = false) {
    result = msg;
    resultError = isError;
    refresh();
  }

  async function refreshPair() {
    const token = ++pairToken;
    const s = state();
    pairWarning = '';
    if (s.publicKey && s.privateKey) {
      const r = await checkPair(s.publicKey, s.privateKey);
      if (token !== pairToken) return;
      if (!r.ok) pairWarning = r.message ?? 'Public and private key do not belong together';
    }
    refresh();
  }

  function onKeysChanged() {
    invalidate();
    refresh();
    void refreshPair();
  }

  async function run(action: Action) {
    const s = state();
    if (requirements(action, s).missing.length) return refresh();
    invalidate();
    const token = runToken;
    refresh();
    try {
      if (action === 'seal') {
        const out = await seal({ yaml: input.value, publicKeyPem: s.publicKey, scope: scope() });
        if (token !== runToken) return;
        output.value = out;
        setResult('Sealed.');
      } else if (action === 'validate') {
        const r = await validate({ yaml: input.value, privateKeyPem: s.privateKey, scope: scope() });
        if (token !== runToken) return;
        output.value = r.keys
          .map((k) => `${k.key}: ${k.ok ? 'OK' : 'FAILED'}${k.hint ? ` (${k.hint})` : ''}${k.decryptsUnder ? ` [decrypts under ${k.decryptsUnder}]` : ''}`)
          .join('\n');
        setResult(r.allOk ? 'All values validate.' : 'Some values failed to validate.', !r.allOk);
      } else {
        const out = await decrypt({ yaml: input.value, privateKeyPem: s.privateKey, scope: scope() });
        if (token !== runToken) return;
        output.value = out;
        setResult('Decrypted.');
      }
    } catch (e) {
      if (token !== runToken) return;
      setResult(e instanceof Error ? e.message : 'Something went wrong.', true);
    }
  }

  for (const r of radios) r.addEventListener('change', () => { invalidate(); refresh(); });
  for (const a of ACTIONS) buttons[a].addEventListener('click', () => void run(a));

  pub.addEventListener('input', () => {
    writePubToUrl(pub.value);
    privInPubWarning = PRIVATE_KEY_RE.test(pub.value)
      ? 'That looks like a private key — it was not added to the URL. Use the private key field.'
      : '';
    onKeysChanged();
  });
  priv.addEventListener('input', onKeysChanged);
  input.addEventListener('input', () => {
    const detected = detectScope(input.value);
    if (detected && detected !== lastDetected) for (const r of radios) r.checked = r.value === detected;
    lastDetected = detected;
    invalidate();
    refresh();
    const ns = namespaceOf(input.value);
    if (ns !== undefined) writeNsToUrl(ns);
  });

  const fromUrl = readPubFromUrl(win.location);
  if (fromUrl.pem) pub.value = fromUrl.pem;
  const nsFromUrl = readNsFromUrl(win.location);
  input.value = exampleSecret(nsFromUrl.ns);
  notice = [fromUrl.error, nsFromUrl.error].filter(Boolean).join('\n');
  onKeysChanged();
}
