// The account selector's label is mutable. The UTF-8 user handle and the
// device name chosen in the Account UI have independent lifetimes.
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
  return { name, displayName: id.display_name?.trim() || name };
}

// Callers verify current credential ownership before requesting this signal.
export function passkeyUpdate(sub: string, rpId: string, id: PasskeyIdentity) {
  const profile = passkeyProfile(id);
  return profile ? { rpId, userId: Buffer.from(sub, 'utf8').toString('base64url'), ...profile } : null;
}
