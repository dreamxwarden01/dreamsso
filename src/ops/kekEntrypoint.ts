import { configuredTrustPaths } from '../pqc/runtimeConfig.js';
import { guardKekStartup } from './kekAdmission.js';

type Configuration = { databaseUrl: string; issuer: string; keyEncryptionKey: string };

/** Called before selecting a signing identity or making schema changes. A
 * configured database must also be checked when the control mount is absent. */
export async function admitConfiguredKek(config: Configuration, env = process.env) {
  const controlled = env.DREAMSSO_KEK_CONTROL !== undefined;
  if (!config.databaseUrl) {
    if (controlled) throw Error('kek_configuration_unavailable');
    return async () => {}; // An unconfigured first-run listener has no database.
  }
  const key = /^[0-9a-f]{64}$/i.test(config.keyEncryptionKey)
    ? Buffer.from(config.keyEncryptionKey, 'hex') : Buffer.alloc(0);
  try {
    if (controlled && (!key.length || env.PQC_FRESH_INSTALL === '1')) throw Error('kek_configuration_unavailable');
    return await guardKekStartup({ databaseUrl: config.databaseUrl, issuer: config.issuer, key,
      paths: configuredTrustPaths(env), env });
  } finally { key.fill(0); }
}
