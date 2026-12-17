import { seal, validate, decrypt, requirements, checkPair, type Action } from '../core/actions';
import { scopeFromAnnotations, type Scope } from '../core/scope';
import { parseSingleResource } from '../core/secret';
import { readPubFromUrl, writePubToUrl } from './url';

const ACTIONS: Action[] = ['seal', 'validate', 'decrypt'];

function detectScope(yaml: string): Scope | null {
  try {
    const res = parseSingleResource(yaml, 'SealedSecret');
    return scopeFromAnnotations(res?.metadata?.annotations ?? res?.spec?.template?.metadata?.annotations);
  } catch {
    return null;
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
    const parts = [notice, pairWarning, ...(needs.length === ACTIONS.length ? needs : [])].filter(Boolean);
    setStatus(parts.join('\n'), Boolean(pairWarning));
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
    refresh();
    void refreshPair();
  }

  async function run(action: Action) {
    const s = state();
    if (requirements(action, s).missing.length) return refresh();
    output.value = '';
    try {
      if (action === 'seal') {
        output.value = await seal({ yaml: input.value, publicKeyPem: s.publicKey, scope: scope() });
        setStatus('Sealed.');
      } else if (action === 'validate') {
        const r = await validate({ yaml: input.value, privateKeyPem: s.privateKey, scope: scope() });
        output.value = r.keys
          .map((k) => `${k.key}: ${k.ok ? 'OK' : 'FAILED'}${k.hint ? ` (${k.hint})` : ''}${k.decryptsUnder ? ` [decrypts under ${k.decryptsUnder}]` : ''}`)
          .join('\n');
        setStatus(r.allOk ? 'All values validate.' : 'Some values failed to validate.', !r.allOk);
      } else {
        output.value = await decrypt({ yaml: input.value, privateKeyPem: s.privateKey, scope: scope() });
        setStatus('Decrypted.');
      }
    } catch (e) {
      setStatus(e instanceof Error ? e.message : 'Something went wrong.', true);
    }
  }

  for (const a of ACTIONS) buttons[a].addEventListener('click', () => void run(a));

  pub.addEventListener('input', () => {
    writePubToUrl(pub.value);
    onKeysChanged();
  });
  priv.addEventListener('input', onKeysChanged);
  input.addEventListener('input', () => {
    const detected = detectScope(input.value);
    if (detected) for (const r of radios) r.checked = r.value === detected;
    refresh();
  });

  const fromUrl = readPubFromUrl(win.location);
  if (fromUrl.pem) pub.value = fromUrl.pem;
  if (fromUrl.error) notice = fromUrl.error;
  onKeysChanged();
}
