import { createPrivateKey, X509Certificate } from 'node:crypto';
import fs from 'node:fs';

export interface MtlsState {
  cn?: string;
  cert?: string; // PEM chain, normalized leaf-first
  key?: string; // PEM PKCS#8 private key
  pendingKey?: string;
  pendingCn?: string;
  enforce?: boolean;
}

// The app and the read-only operator use the same policy. An absent file is
// normal before enrollment. An unreadable or malformed file is never opt-out.
export function readMtlsState(file: string, read: (file:string, limit:number)=>Buffer = name => fs.readFileSync(name)): MtlsState {
  let bytes: Buffer | undefined;
  try {
    if (!file) throw Error();
    if (!fs.lstatSync(file, {throwIfNoEntry:false})) return {};
    bytes = read(file, 128 * 1024);
    const state = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes));
    if (!state || typeof state !== 'object' || Array.isArray(state)) throw Error();
    return state;
  } catch {
    throw Error('account_mtls_state_unavailable');
  } finally { bytes?.fill(0); }
}

export function selectMtlsIdentity(state: MtlsState): {cert:string; key:string} | null {
  const {enforce, cert, key} = state;
  // A pending CSR alone does not enable mTLS.
  if (enforce === false || (enforce === undefined && cert === undefined && key === undefined)) return null;
  try {
    if (enforce !== true || typeof cert !== 'string' || typeof key !== 'string') throw Error();
    const leaf = new X509Certificate(cert);
    const now = Date.now();
    if (!(now >= Date.parse(leaf.validFrom) && now < Date.parse(leaf.validTo))
        || !leaf.checkPrivateKey(createPrivateKey(key))) throw Error();
    return {cert, key};
  } catch {
    throw Error('account_mtls_identity_unavailable');
  }
}
