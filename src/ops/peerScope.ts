import { hash, need } from './attestation.js';
import { normalizeSlug } from '../clientNormalize.js';

/** The ceremony must name the entire pinned set. Only the account application
 * and explicitly deactivated peers are outside role-catalog comparison. */
export function catalogScope(ids: string[], clients: string | undefined, account: string,
  active: (id:string)=>boolean): string[] {
  const configured = clients?.split(',').map(v=>v.trim()) ?? [];
  need(Array.isArray(ids) && ids.length > 0 && ids.length <= 8 && new Set(ids).size === ids.length &&
    ids.every(id=>typeof id === 'string' && !normalizeSlug(id).error && normalizeSlug(id).value === id) &&
    hash([...ids].sort()) === hash(configured.sort()), 'scope_mismatch');
  return ids.filter(id=>id !== account && active(id)).sort();
}
