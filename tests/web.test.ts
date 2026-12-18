// @vitest-environment jsdom
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { init } from '../src/web/main';
import { encodePub } from '../src/web/url';
import { exampleSecret } from '../src/web/example';
import { checkPair } from '../src/core/actions';

const fx = (n: string) => readFileSync(resolve(process.cwd(), 'tests/fixtures', n), 'utf8');
const html = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
const body = html.slice(html.indexOf('<body>') + 6, html.indexOf('</body>')).replace(/<script[\s\S]*?<\/script>/g, '');

const $ = (id: string) => document.getElementById(id) as any;
const fill = (id: string, v: string) => { $(id).value = v; $(id).dispatchEvent(new Event('input', { bubbles: true })); };
const tick = () => new Promise((r) => setTimeout(r, 50));
const radio = () => (document.querySelector('input[name=scope]:checked') as HTMLInputElement).value;

function boot(search = '') {
  document.body.innerHTML = body;
  history.replaceState(null, '', '/' + search);
  init(document);
}

beforeEach(() => { localStorage.clear(); sessionStorage.clear(); });

describe('web page', () => {
  it('index.html has CSP and no inline script/style', () => {
    expect(html).toContain("connect-src 'none'");
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/);
    expect(html).not.toContain('<style');
    expect(html).not.toMatch(/ style=/);
  });

  it('disables all buttons and names missing items with empty keys', () => {
    boot();
    fill('input', '');
    for (const b of ['btn-seal', 'btn-validate', 'btn-decrypt']) expect($(b).disabled).toBe(true);
    expect($('status').textContent).toContain('public key');
    expect($('status').textContent).toContain('private key');
    expect($('status').getAttribute('role')).toBe('status');
    expect($('output').readOnly).toBe(true);
    expect(radio()).toBe('strict');
  });

  it('pub enables Seal only and updates location.search', () => {
    boot();
    fill('input', fx('plain.secret.yaml'));
    fill('pub', fx('pub-spki.pem'));
    expect($('btn-seal').disabled).toBe(false);
    expect($('btn-validate').disabled).toBe(true);
    expect($('btn-decrypt').disabled).toBe(true);
    expect(location.search).toContain('pub=');
    fill('pub', '');
    expect(location.search).not.toContain('pub=');
  });

  it('priv enables Validate/Decrypt only once input is non-empty', () => {
    boot();
    fill('input', '');
    fill('priv', fx('key-pkcs8.pem'));
    expect($('btn-validate').disabled).toBe(true);
    fill('input', 'x: 1');
    expect($('btn-validate').disabled).toBe(false);
    expect($('btn-decrypt').disabled).toBe(false);
    expect($('btn-seal').disabled).toBe(true);
  });

  it('loads pub from the URL; malformed pub shows a message', () => {
    const pem = fx('pub-spki.pem');
    boot('?pub=' + encodePub(pem));
    expect($('pub').value).toBe(pem);
    expect(() => boot('?pub=%25%25%25')).not.toThrow();
    expect($('pub').value).toBe('');
    expect($('status').textContent).toMatch(/not valid/);
  });

  it('explains every disabled button', () => {
    boot();
    fill('input', 'x: 1');
    fill('pub', fx('pub-spki.pem'));
    let s = $('status').textContent;
    expect(s).toContain('Validate needs: private key');
    expect(s).toContain('Decrypt needs: private key');
    expect(s).not.toContain('Seal needs');
    fill('pub', '');
    fill('priv', fx('key-pkcs8.pem'));
    s = $('status').textContent;
    expect(s).toContain('Seal needs: public key');
    expect(s).not.toContain('Validate needs');
  });

  it('clears output and result status when anything changes', async () => {
    boot();
    fill('pub', fx('pub-spki.pem'));
    fill('input', fx('plain.secret.yaml'));
    $('btn-seal').click();
    await tick();
    expect($('output').value).toContain('SealedSecret');
    expect($('status').textContent).toContain('Sealed.');
    fill('input', fx('plain.secret.yaml') + '\n');
    expect($('output').value).toBe('');
    expect($('status').textContent).not.toContain('Sealed.');
    $('btn-seal').click();
    await tick();
    (document.querySelector('input[value=namespace-wide]') as HTMLInputElement).checked = true;
    document.querySelector('input[value=namespace-wide]')!.dispatchEvent(new Event('change', { bubbles: true }));
    expect($('output').value).toBe('');
    expect($('status').textContent).not.toContain('Sealed.');
  });

  it('drops a result that completes after the user edited', async () => {
    boot();
    fill('pub', fx('pub-spki.pem'));
    fill('input', fx('plain.secret.yaml'));
    $('btn-seal').click();
    fill('input', fx('plain.secret.yaml') + '\n');
    await tick();
    expect($('output').value).toBe('');
    expect($('status').textContent).not.toContain('Sealed.');
  });

  it('keeps a manual scope choice across input edits and uses it', async () => {
    boot();
    fill('priv', fx('key-pkcs8.pem'));
    const sealed = fx('cluster-wide.sealed.yaml');
    fill('input', sealed);
    expect(radio()).toBe('cluster-wide');
    const strict = document.querySelector('input[value=strict]') as HTMLInputElement;
    strict.checked = true;
    strict.dispatchEvent(new Event('change', { bubbles: true }));
    fill('input', sealed + '\n');
    expect(radio()).toBe('strict');
    $('btn-validate').click();
    await tick();
    expect($('output').value).toContain('decrypts under cluster-wide');
    expect($('status').textContent).toMatch(/failed/i);
  });

  it('a private key pasted into the public-key box never reaches the URL', () => {
    boot();
    const key = fx('key-pkcs8.pem');
    fill('pub', fx('pub-spki.pem'));
    expect(location.search).toContain('pub=');
    fill('pub', key);
    expect(location.search).not.toContain('pub');
    expect(location.href).not.toContain(encodePub(key));
    expect($('status').textContent).toContain('That looks like a private key — it was not added to the URL. Use the private key field.');
    fill('pub', fx('pub-spki.pem'));
    expect(location.search).toContain('pub=');
    expect($('status').textContent).not.toContain('looks like a private key');
  });

  it('page scope auto-detect ignores template annotations', () => {
    boot();
    const y = fx('strict.sealed.yaml').replace('  template:\n    metadata:\n', '  template:\n    metadata:\n      annotations:\n        sealedsecrets.bitnami.com/cluster-wide: "true"\n');
    expect(y).toContain('cluster-wide');
    fill('input', y);
    expect(radio()).toBe('strict');
  });

  it('never leaks the private key into URL or storage', () => {
    boot();
    const key = fx('key-pkcs8.pem');
    fill('priv', key);
    const body64 = key.split('\n')[1];
    expect(location.href).not.toContain(body64);
    expect(location.href).not.toContain(encodePub(key));
    expect(JSON.stringify({ ...localStorage })).not.toContain(body64);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(body64);
  });

  it('auto-selects scope from a pasted SealedSecret and lets the user change it', () => {
    boot();
    fill('input', fx('cluster-wide.sealed.yaml'));
    expect(radio()).toBe('cluster-wide');
    const ns = document.querySelector('input[value=namespace-wide]') as HTMLInputElement;
    ns.checked = true;
    expect(radio()).toBe('namespace-wide');
  });

  it('seals, validates (no values) and decrypts', async () => {
    boot();
    fill('pub', fx('pub-spki.pem'));
    fill('priv', fx('key-pkcs8.pem'));
    fill('input', fx('plain.secret.yaml'));
    await tick();
    $('btn-seal').click();
    await tick();
    const sealed = $('output').value;
    expect(sealed).toContain('SealedSecret');
    fill('input', sealed);
    $('btn-validate').click();
    await tick();
    expect($('output').value).toMatch(/password: OK/);
    expect($('output').value).not.toContain('s3cr3t!');
    $('btn-decrypt').click();
    await tick();
    expect($('output').value).toContain('kind: Secret');
  });

  it('warns when the keys are a mismatched pair', async () => {
    boot();
    const kp = await crypto.subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    fill('pub', fx('pub-spki.pem'));
    fill('priv', `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PRIVATE KEY-----\n`);
    await tick();
    expect($('status').textContent).toMatch(/do not belong together/);
  });

  it('prefills the example Secret with raw stringData and the default namespace', () => {
    boot();
    expect($('input').value).toBe(exampleSecret());
    expect($('input').value).toContain('stringData:');
    expect($('input').value).toContain('namespace: default');
    expect($('btn-seal').disabled).toBe(true);
    expect($('status').textContent).toContain('Seal needs: public key');
    expect($('status').textContent).not.toContain('Validate needs: input');
    fill('pub', fx('pub-spki.pem'));
    expect($('btn-seal').disabled).toBe(false);
  });

  it('untouched example leaves the URL without ns', () => {
    boot();
    expect(location.search).not.toContain('ns=');
  });

  it('?ns= prefills the namespace in the example', () => {
    boot('?ns=team-a');
    expect($('input').value).toContain('namespace: team-a');
    expect($('input').value).not.toContain('namespace: default');
    expect(location.search).toContain('ns=team-a');
  });

  it('invalid ?ns= is ignored with a visible notice', () => {
    boot('?ns=Bad_NS');
    expect($('input').value).toContain('namespace: default');
    expect($('status').textContent).toMatch(/ns.*not valid/);
  });

  it('editing the namespace in the YAML updates ?ns=', () => {
    boot();
    fill('input', exampleSecret('other-ns'));
    expect(new URLSearchParams(location.search).get('ns')).toBe('other-ns');
  });

  it('removing or emptying the namespace removes ?ns=', () => {
    boot('?ns=team-a');
    fill('input', exampleSecret('x').replace('  namespace: x\n', ''));
    expect(location.search).not.toContain('ns=');
    fill('input', exampleSecret('x'));
    expect(location.search).toContain('ns=x');
    fill('input', exampleSecret('x').replace('namespace: x', 'namespace: ""'));
    expect(location.search).not.toContain('ns=');
    fill('input', exampleSecret('x'));
    fill('input', exampleSecret('x').replace('namespace: x', 'namespace: Not_Valid'));
    expect(location.search).not.toContain('ns=');
  });

  it('unparsable YAML leaves the URL unchanged', () => {
    boot();
    fill('input', exampleSecret('keep-me'));
    fill('input', 'a: [unclosed\n  b: : :');
    expect(new URLSearchParams(location.search).get('ns')).toBe('keep-me');
  });

  it('pub and ns coexist after every update', () => {
    boot('?x=1');
    fill('pub', fx('pub-spki.pem'));
    fill('input', exampleSecret('team-b'));
    let p = new URLSearchParams(location.search);
    expect(p.get('ns')).toBe('team-b');
    expect(p.get('pub')).toBeTruthy();
    expect(p.get('x')).toBe('1');
    fill('pub', fx('pub-spki.pem').trim() + '\n');
    fill('pub', fx('key-pkcs8.pem'));
    p = new URLSearchParams(location.search);
    expect(p.get('ns')).toBe('team-b');
    expect(p.get('pub')).toBeNull();
    expect(p.get('x')).toBe('1');
  });

  it('seals the default example end to end', async () => {
    boot();
    fill('pub', fx('pub-spki.pem'));
    $('btn-seal').click();
    await tick();
    const out = $('output').value;
    expect(out).toContain('kind: SealedSecret');
    expect(out).toContain('namespace: default');
    expect(out).toMatch(/username:/);
    expect(out).toMatch(/password:/);
    expect(out).not.toContain('change-me');
  });

  it('does not call replaceState when the URL would not change', () => {
    boot();
    fill('input', exampleSecret('keep'));
    const spy = vi.spyOn(history, 'replaceState');
    fill('input', exampleSecret('keep') + '# c\n');
    fill('input', exampleSecret('keep') + '# cc\n');
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  it('a throwing replaceState does not stop output clearing or status refresh', async () => {
    boot();
    fill('pub', fx('pub-spki.pem'));
    $('btn-seal').click();
    await tick();
    expect($('output').value).toContain('SealedSecret');
    const spy = vi.spyOn(history, 'replaceState').mockImplementation(() => { throw new DOMException('x', 'SecurityError'); });
    expect(() => fill('input', exampleSecret('new-ns'))).not.toThrow();
    expect($('output').value).toBe('');
    expect($('status').textContent).not.toContain('Sealed.');
    spy.mockRestore();
  });
});

describe('demo', () => {
  const waitFor = async (cond: () => boolean, ms = 8000) => {
    const end = Date.now() + ms;
    while (!cond()) {
      if (Date.now() > end) throw new Error('timeout waiting for condition');
      await new Promise((r) => setTimeout(r, 20));
    }
  };
  const sealed = () => $('output').value.includes('kind: SealedSecret');

  beforeEach(() => {
    (URL as any).createObjectURL = vi.fn(() => 'blob:demo');
    (URL as any).revokeObjectURL = vi.fn();
    (window as any).confirm = vi.fn(() => true);
  });

  it('Try demo fills both key fields, sets the example Secret and seals automatically', async () => {
    boot();
    fill('input', 'x: 1');
    $('btn-demo').click();
    await waitFor(sealed);
    expect($('pub').value).toContain('BEGIN PUBLIC KEY');
    expect($('priv').value).toContain('BEGIN PRIVATE KEY');
    expect($('input').value).toBe(exampleSecret());
    expect($('output').value).toContain('kind: SealedSecret');
  });

  it('banner is visible with demo keys and says they are for trying things out', async () => {
    boot();
    expect($('demo-banner').hidden).toBe(true);
    expect($('demo-banner').getAttribute('role')).toBe('note');
    $('btn-demo').click();
    await waitFor(sealed);
    expect($('demo-banner').hidden).toBe(false);
    expect($('demo-banner').textContent).toMatch(/trying things out/);
    expect($('link-demo-public').getAttribute('download')).toBe('webseal-demo-public.pem');
    expect($('link-demo-private').getAttribute('download')).toBe('webseal-demo-private.pem');
    expect($('link-demo-public').getAttribute('href')).toBe('blob:demo');
    expect($('link-demo-private').getAttribute('href')).toBe('blob:demo');
  });

  it('Clear demo empties the key fields, hides the banner and keeps the input', async () => {
    boot();
    $('btn-demo').click();
    await waitFor(sealed);
    const secret = $('input').value;
    $('btn-clear-demo').click();
    expect($('pub').value).toBe('');
    expect($('priv').value).toBe('');
    expect($('demo-banner').hidden).toBe(true);
    expect($('input').value).toBe(secret);
    expect($('output').value).toBe('');
    expect((URL as any).revokeObjectURL).toHaveBeenCalled();
  });

  it('does not write ?pub= and never puts the private key in URL or storage', async () => {
    boot();
    $('btn-demo').click();
    await waitFor(sealed);
    expect(location.search).not.toContain('pub=');
    const priv = $('priv').value as string;
    const body64 = priv.split('\n')[1];
    expect(location.href).not.toContain(body64);
    expect(decodeURIComponent(location.href)).not.toContain(body64);
    expect(JSON.stringify({ ...localStorage })).not.toContain(body64);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(body64);
  });

  it('?demo and ?demo=1 run the demo on load; ?demo=0 and ?demo=false do not', async () => {
    for (const q of ['?demo', '?demo=1']) {
      boot(q);
      await waitFor(sealed);
      expect($('demo-banner').hidden).toBe(false);
      expect(location.search).toContain('demo');
    }
    for (const q of ['?demo=0', '?demo=false', '']) {
      boot(q);
      await tick();
      expect($('demo-banner').hidden).toBe(true);
      expect($('pub').value).toBe('');
    }
  });

  it('?demo with a malformed ?pub= still runs the demo', async () => {
    boot('?demo&pub=%25%25%25');
    await waitFor(sealed);
    expect($('pub').value).toContain('BEGIN PUBLIC KEY');
  });

  it('?demo honours a valid ?ns=', async () => {
    boot('?demo&ns=team-a');
    await waitFor(sealed);
    expect($('input').value).toBe(exampleSecret('team-a'));
    expect($('output').value).toContain('namespace: team-a');
  });

  it('a pasted private key makes Try demo ask; declining leaves fields untouched', async () => {
    boot();
    fill('priv', fx('key-pkcs8.pem'));
    fill('pub', fx('pub-spki.pem'));
    fill('input', 'x: 1');
    (window as any).confirm = vi.fn(() => false);
    $('btn-demo').click();
    await tick();
    expect((window as any).confirm).toHaveBeenCalledTimes(1);
    expect($('priv').value).toBe(fx('key-pkcs8.pem'));
    expect($('pub').value).toBe(fx('pub-spki.pem'));
    expect($('input').value).toBe('x: 1');
    expect($('demo-banner').hidden).toBe(true);
  });

  it('two quick clicks: last click wins and output matches the keys shown', async () => {
    boot();
    $('btn-demo').click();
    $('btn-demo').click();
    await waitFor(sealed);
    await tick();
    const r = await checkPair($('pub').value, $('priv').value);
    expect(r.ok).toBe(true);
    expect(sealed()).toBe(true);
  });

  it('when key generation fails the status shows the error and no banner appears', async () => {
    boot();
    const spy = vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValue(new DOMException('boom', 'OperationError'));
    $('btn-demo').click();
    await waitFor(() => /boom|demo/i.test($('status').textContent) && !/Generating/.test($('status').textContent));
    spy.mockRestore();
    expect($('status').textContent).toMatch(/boom/);
    expect($('status').classList.contains('error')).toBe(true);
    expect($('demo-banner').hidden).toBe(true);
    expect($('pub').value).toBe('');
  });

  it('status says "Generating demo keys…" while generating', async () => {
    boot();
    $('btn-demo').click();
    expect($('status').textContent).toContain('Generating demo keys…');
    await waitFor(sealed);
    expect($('status').textContent).not.toContain('Generating');
  });
});
