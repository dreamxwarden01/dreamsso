// The account selector's label is mutable. The UTF-8 user handle and the
// device name chosen in the Account UI have independent lifetimes.
export type LabelSource = 'email' | 'username';
export interface PasskeyIdentity {
  email: string | null;
  email_verified: boolean;
  username: string | null;
  display_name: string;
}

export function passkeyProfile(id: PasskeyIdentity) {
  const email = id.email_verified && id.email?.trim() ? id.email : null;
  const name = email || id.username;
  if (!name?.trim()) return null;
  const source: LabelSource = email ? 'email' : 'username';
  return { name, displayName: id.display_name?.trim() || name, source };
}

export function passkeyUpdate(sub: string, rpId: string, id: PasskeyIdentity & { has_modern: boolean }) {
  // The WebAuthn signal is scoped to an account, never to one credential.
  // Legacy-only accounts are excluded. A mixed account can update all labels.
  if (id.has_modern !== true) return null;
  const profile = passkeyProfile(id);
  if (!profile) return null;
  return {
    rpId, userId: Buffer.from(sub, 'utf8').toString('base64url'),
    name: profile.name, displayName: profile.displayName,
  };
}

export function registrationRecord(challenge: string, source: LabelSource): string {
  return JSON.stringify({ challenge, source });
}

// A ceremony already in progress during the rollout used a bare challenge.
// Save the source selected when the options were issued, never a client field
// or an email address supplied later in the ceremony.
export function parseRegistrationRecord(value: string | null) {
  if (!value) return null;
  if (/^[a-zA-Z0-9_-]+$/.test(value)) return { challenge: value, source: 'legacy' as const };
  try {
    const record: unknown = JSON.parse(value);
    if (!record || typeof record !== 'object' || !('challenge' in record) || !('source' in record)
      || typeof record.challenge !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(record.challenge)
      || (record.source !== 'email' && record.source !== 'username')) return null;
    return { challenge: record.challenge, source: record.source };
  } catch { return null; }
}
