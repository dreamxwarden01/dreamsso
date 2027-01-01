import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type pg from 'pg';
import { config } from '../config.js';
import { SLUG_RE } from '../clientNormalize.js';
import { readOperatorFile } from '../pqc/operatorApplication.js';
import { canonicalDigest } from '../pqc/canonical.js';
import { scopesAllowed } from '../oidc/scopes.js';
import { lockRoleWrites } from './roleChanges.js';
import { enqueueProfileChanges, recordRpLogin } from './profileChanges.js';

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const MAX_SUBJECTS = 500;
const scopeNames = ['profile', 'email'] as const;
const digest = (b: Buffer) => createHash('sha256').update(b).digest('hex');
function requireEvidence(condition: unknown): asserts condition {
  if (!condition) throw Error('login_evidence_invalid');
}

// The private manifest is an operator attestation, not an RP signature. A
// mirror account or role assignment alone does not establish a past login.
function readEvidence(directory: string, clientId: string) {
  const owner = process.getuid?.();
  requireEvidence(owner !== undefined && path.isAbsolute(directory) && fs.realpathSync(directory) === directory);
  const folder = fs.lstatSync(directory);
  requireEvidence(folder.isDirectory() && folder.uid === owner && (folder.mode & 0o7777) === 0o700);
  function read(name: string, limit: number) {
    const file = path.join(directory, name);
    const stat = fs.lstatSync(file);
    requireEvidence(stat.uid === owner && [0o400, 0o600].includes(stat.mode & 0o7777));
    return readOperatorFile(file, limit);
  }
  const evidence = read('attestation.json', 4096);
  const subjects = read('subjects.txt', MAX_SUBJECTS * 37);
  try {
    const text = evidence.toString('utf8').replace(/\n$/, '');
    const proof = JSON.parse(text);
    // Compact UTF-8 JSON with unique keys. No profile values, URLs for
    // delivery, bearer tokens or source-side SQL are accepted.
    requireEvidence(proof?.v === 1 && JSON.stringify(proof) === text
      && Object.keys(proof).sort().join(',') === 'client_id,granted_scopes,issuer,registered_at,source,subjects_sha256,v'
      && proof.source === 'verified_successful_oidc_logins'
      && proof.issuer === config.issuer && proof.client_id === clientId
      && typeof proof.registered_at === 'string' && proof.subjects_sha256 === digest(subjects)
      && Array.isArray(proof.granted_scopes) && proof.granted_scopes.length > 0
      && new Set(proof.granted_scopes).size === proof.granted_scopes.length
      && proof.granted_scopes.every((s: unknown) => s === 'profile' || s === 'email'));
    const lines = subjects.toString('utf8').split('\n');
    requireEvidence(lines.pop() === '' && lines.length > 0 && lines.every(s => UUID.test(s)) && new Set(lines).size === lines.length);
    return { subjects: lines.sort(), registeredAt: proof.registered_at as string,
      grants: proof.granted_scopes as string[], evidenceDigest: digest(evidence) };
  } finally { subjects.fill(0);evidence.fill(0); }
}

/** Offline maintenance only. The CLI owns the deployment lock, KEK
 * admission and schema validation. Preview never takes write locks. */
export async function importRpLogins(database: pg.Pool, clientId: string, directory: string, approval?: string) {
  requireEvidence(SLUG_RE.test(clientId) && clientId !== config.accountClientId);
  const batch = readEvidence(directory, clientId);
  const apply = approval !== undefined;
  const db = await database.connect();
  try {
    await db.query(apply ? 'BEGIN' : 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    if (apply) await lockRoleWrites(db);
    const { rows: [client] } = await db.query(`SELECT allowed_scopes,events_uri,
        to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS registered_at,
        to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS updated_at
      FROM oauth_clients WHERE client_id=$1 AND NOT is_system AND disabled_at IS NULL
        AND NULLIF(btrim(events_uri),'') IS NOT NULL${apply ? ' FOR SHARE' : ''}`, [clientId]);
    requireEvidence(client && client.registered_at === batch.registeredAt && scopesAllowed('openid', client.allowed_scopes));
    const scopes = scopeNames.filter(s => batch.grants.includes(s) && client.allowed_scopes.includes(s));
    requireEvidence(scopes.length > 0);
    const confirmation = canonicalDigest({ domain: 'dreamsso/rp-login-history/v1', evidence: batch.evidenceDigest, client });
    requireEvidence(!apply || approval === confirmation);

    // Lock identities before reading history to include any concurrent
    // successful code exchange and prevent a duplicate notification.
    const users = await db.query(`SELECT sub FROM identities WHERE sub=ANY($1::uuid[]) AND deleted_at IS NULL
      ORDER BY sub${apply ? ' FOR UPDATE' : ''}`, [batch.subjects]);
    requireEvidence(users.rowCount === batch.subjects.length);
    const { rows } = await db.query<{user_sub:string;granted_scopes:string[]}>(
      'SELECT user_sub,granted_scopes FROM rp_login_history WHERE user_sub=ANY($1::uuid[]) AND client_id=$2',
      [batch.subjects, clientId]);
    const prior = new Map(rows.map(r => [r.user_sub, r.granted_scopes]));
    let additions = 0, enqueued = 0;
    for (const sub of batch.subjects) {
      const fresh = scopes.filter(s => !prior.get(sub)?.includes(s));
      if (!fresh.length) continue;
      additions++;
      if (!apply) continue;
      await recordRpLogin(db, sub, clientId, fresh);
      enqueued += await enqueueProfileChanges(db, sub, clientId, fresh);
    }
    if ((await db.query('COMMIT')).command !== 'COMMIT') throw Error('history_commit_unconfirmed');
    return { mode: apply ? 'applied' : 'preview', total: batch.subjects.length,
      additions, unchanged: batch.subjects.length - additions, enqueued, confirmation };
  } catch (error) {
    await db.query('ROLLBACK').catch(() => {});
    throw error;
  } finally { db.release(true); }
}
