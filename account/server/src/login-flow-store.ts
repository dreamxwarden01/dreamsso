import crypto from 'node:crypto';

export interface LoginFlowRecord { verifier: string; state: string; nonce: string; returnTo: string }
export interface LoginFlowStorage {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ex: 'EX', seconds: number, nx: 'NX'): Promise<unknown>;
  eval(script: string, numberOfKeys: number, ...args: (string | number)[]): Promise<unknown>;
}
export class LoginFlowUnavailable extends Error { constructor() { super('login_flow_unavailable'); } }
const opaque = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
function validate(value: unknown): LoginFlowRecord {
  const v = value as LoginFlowRecord;
  if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).sort().join(',') !== 'nonce,returnTo,state,verifier'
    || typeof v.verifier !== 'string' || !/^[A-Za-z0-9_-]{43,128}$/.test(v.verifier)
    || typeof v.state !== 'string' || !/^[A-Za-z0-9_-]{22,128}$/.test(v.state)
    || typeof v.nonce !== 'string' || !/^[A-Za-z0-9_-]{22,128}$/.test(v.nonce)
    || typeof v.returnTo !== 'string' || v.returnTo.length > 2048 || !v.returnTo.startsWith('/')
    || v.returnTo.startsWith('//') || v.returnTo.includes('://') || /[\\\x00-\x1f\x7f]/.test(v.returnTo)) throw new LoginFlowUnavailable();
  return { verifier: v.verifier, state: v.state, nonce: v.nonce, returnTo: v.returnTo };
}
const key = (id: string) => 'acct:login-flow:' + id;

/** Browser cookies hold only an unguessable handle. In particular, a browser
 * cannot select the nonce against which a signed token response is checked.
 */
export function createLoginFlowStore(storage: LoginFlowStorage) {
  return {
    async create(input: LoginFlowRecord): Promise<string> {
      const data = JSON.stringify(validate(input));
      try {
        for (let attempt = 0; attempt < 3; attempt++) {
          const id = crypto.randomBytes(32).toString('base64url');
          if (await storage.set(key(id), data, 'EX', 600, 'NX') === 'OK') return id;
        }
      } catch { throw new LoginFlowUnavailable(); }
      throw new LoginFlowUnavailable();
    },
    async consume(id: unknown, state: unknown): Promise<LoginFlowRecord | null> {
      if (!opaque(id) || typeof state !== 'string' || !/^[A-Za-z0-9_-]{22,128}$/.test(state)) return null;
      let raw: string | null, flow: LoginFlowRecord;
      try {
        raw = await storage.get(key(id));
        if (raw === null) return null;
        if (Buffer.byteLength(raw) > 8192) throw new LoginFlowUnavailable();
        flow = validate(JSON.parse(raw));
        if (flow.state !== state) return null;
        const consumed = await storage.eval(`
          local raw = redis.call('GET', KEYS[1])
          if not raw then return false end
          if raw ~= ARGV[1] then return false end
          redis.call('DEL', KEYS[1])
          return 1
        `, 1, key(id), raw);
        if (consumed === 1) return flow;
        if (consumed === null || consumed === false) return null;
        throw new LoginFlowUnavailable();
      } catch { throw new LoginFlowUnavailable(); }
    },
  };
}
