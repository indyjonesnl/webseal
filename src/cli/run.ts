import { checkPair, decrypt, requirements, seal, validate, type Action } from '../core/actions';
import { WebsealError } from '../core/errors';
import { SCOPES, type Scope } from '../core/scope';

export type Io = {
  stdin: () => Promise<string>;
  readFile: (p: string) => Promise<string>;
  stdout: (s: string) => void;
  stderr: (s: string) => void;
};

const USAGE = `Usage: webseal <seal|validate|decrypt> [file|-] [options]

Commands:
  seal      Encrypt a Secret into a SealedSecret (needs a public key)
  validate  Check that every value of a SealedSecret decrypts (needs a private key)
  decrypt   Decrypt a SealedSecret into a Secret (needs a private key)

Options:
  --public-key <file>   Public key or certificate file (env WEBSEAL_PUBLIC_KEY: file path or PEM)
  --private-key <file>  Private key file (env WEBSEAL_PRIVATE_KEY: file path or PEM)
  --scope <scope>       strict | namespace-wide | cluster-wide
                        (seal default: strict; validate/decrypt default: from annotations)
  --json                JSON output (validate only)

Input is read from the file argument, or stdin when absent or "-".
Key material must never be passed as an argument value.
`;

class UsageError extends Error {}

type Args = { command: Action; file?: string; publicKey?: string; privateKey?: string; scope?: Scope; json: boolean };

function parseArgs(argv: string[]): Args {
  const [command, ...rest] = argv;
  if (command !== 'seal' && command !== 'validate' && command !== 'decrypt') {
    throw new UsageError(command ? `Unknown command: ${command}` : 'Missing command');
  }
  const a: Args = { command, json: false };
  const takeValue = (flag: string, i: number): string => {
    const v = rest[i + 1];
    if (v === undefined) throw new UsageError(`Missing value for ${flag}`);
    return v;
  };
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i];
    if (t.includes('-----BEGIN')) throw new UsageError('Arguments must be file paths or flags, not key material');
    if (t === '--json') a.json = true;
    else if (t === '--public-key' || t === '--private-key') {
      const v = takeValue(t, i++);
      if (v.includes('-----BEGIN')) throw new UsageError(`${t}: pass a file path, not key material`);
      if (t === '--public-key') a.publicKey = v;
      else a.privateKey = v;
    } else if (t === '--scope') {
      const v = takeValue(t, i++);
      if (!(SCOPES as string[]).includes(v)) throw new UsageError(`Unknown scope (expected ${SCOPES.join(', ')})`);
      a.scope = v as Scope;
    } else if (t === '-' || !t.startsWith('-')) {
      if (a.file !== undefined) throw new UsageError('Only one input file is accepted');
      a.file = t;
    } else throw new UsageError(`Unknown option: ${t}`);
  }
  if (a.json && command !== 'validate') throw new UsageError('--json is only valid for validate');
  return a;
}

export async function run(argv: string[], env: Record<string, string | undefined>, io: Io): Promise<number> {
  try {
    const a = parseArgs(argv);

    const readFileSafe = async (p: string, what: string): Promise<string> => {
      try {
        return await io.readFile(p);
      } catch {
        throw new WebsealError(what === 'input' ? `Cannot read input file: ${p}` : `Cannot read ${what} file`, 'USAGE');
      }
    };
    const loadKey = async (flag: string | undefined, envVal: string | undefined, what: string): Promise<string> => {
      if (flag) return readFileSafe(flag, what);
      if (envVal) return envVal.includes('-----BEGIN') ? envVal : readFileSafe(envVal, what);
      return '';
    };

    const wantPublic = a.command === 'seal';
    const publicKey = wantPublic ? await loadKey(a.publicKey, env.WEBSEAL_PUBLIC_KEY, 'public key') : '';
    const privateKey = wantPublic ? '' : await loadKey(a.privateKey, env.WEBSEAL_PRIVATE_KEY, 'private key');
    const keyMissing = requirements(a.command, { publicKey, privateKey, input: 'x' }).missing;
    if (keyMissing.length) throw new WebsealError(`Missing ${keyMissing.join(', ')}`, 'USAGE');

    const input = a.file && a.file !== '-' ? await readFileSafe(a.file, 'input') : await io.stdin();
    const { missing } = requirements(a.command, { publicKey, privateKey, input });
    if (missing.length) throw new WebsealError(`Missing ${missing.join(', ')}`, 'USAGE');

    if (a.command === 'seal') {
      io.stdout(await seal({ yaml: input, publicKeyPem: publicKey, scope: a.scope ?? 'strict' }));
      return 0;
    }
    if (a.command === 'decrypt') {
      io.stdout(await decrypt({ yaml: input, privateKeyPem: privateKey, scope: a.scope }));
      return 0;
    }
    const r = await validate({ yaml: input, privateKeyPem: privateKey, scope: a.scope });
    if (a.json) io.stdout(JSON.stringify(r, null, 2) + '\n');
    else {
      io.stdout(`scope: ${r.scope}\n`);
      for (const k of r.keys) io.stdout(`${k.ok ? 'OK  ' : 'FAIL'} ${k.key}${k.hint ? ` (${k.hint})` : ''}\n`);
    }
    return r.allOk ? 0 : 1;
  } catch (e) {
    if (e instanceof UsageError) {
      io.stderr(`${e.message}\n\n${USAGE}`);
      return 2;
    }
    if (e instanceof WebsealError) {
      io.stderr(`Error: ${e.message}\n`);
      return e.code === 'USAGE' ? 2 : 1;
    }
    io.stderr('Error: unexpected failure\n');
    return 1;
  }
}
