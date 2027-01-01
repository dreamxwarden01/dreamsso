/** OIDC profile groups shared by role seeds and versioned profile updates. */
export interface ProvisioningProfile {
  preferred_username?: string;
  name?: string;
  picture?: string | null;
  email?: string | null;
  email_verified?: boolean;
}
export interface ProvisioningIdentity {
  user_sub: string;
  username: unknown;
  display_name: unknown;
  avatar: unknown;
  email: unknown;
  email_verified: unknown;
}

const profileText = (value: unknown): value is string =>
  typeof value === 'string' && value.trim().length > 0 && !/[\u0000-\u001f\u007f\ud800-\udfff]/u.test(value);

const bounded = (value: unknown, max: number): value is string =>
  profileText(value) && Array.from(value).length <= max;

// Keep the existing, stricter UTF-16 limits on new identity inputs. Historical
// claims above use Unicode code points. Both reject the same unsafe characters.
export const validDisplayName = (value: string): boolean =>
  value.length <= 100 && profileText(value);
export const validIdentityEmail = (value: string): boolean =>
  value.length <= 254 && profileText(value) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);

/**
 * Match the destination's registered OIDC claim scopes. Historical malformed
 * display metadata must not prevent an authority mutation from committing.
 * Omit only an invalid claim group rather than truncating an identity or
 * exposing values in diagnostics. Even an empty seed preserves the intent to
 * create a subject-only RP entry. An empty profile is never sent on its own.
 */
export function provisioningProfile(identity: ProvisioningIdentity, scopes: unknown,
  report: () => void = () => console.warn('provisioning_profile_omitted')): ProvisioningProfile {
  const profile: ProvisioningProfile = {};
  const invalid = (): void => { try { report(); } catch { /* Diagnostics cannot block authority changes. */ } };
  if (!Array.isArray(scopes) || scopes.some(scope => typeof scope !== 'string')) {
    invalid();
    return profile;
  }
  if (scopes.includes('profile')) {
    if (!(identity.username === null || bounded(identity.username, 20)) || !bounded(identity.display_name, 100)
      || !(identity.avatar === null || typeof identity.avatar === 'string'
        && identity.avatar.startsWith(identity.user_sub + '-')
        && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9a-f]{16}\.webp$/.test(identity.avatar))) invalid();
    else {
      if (identity.username !== null) profile.preferred_username = identity.username;
      profile.name = identity.display_name;
      profile.picture = identity.avatar;
    }
  }
  if (scopes.includes('email')) {
    if (!(identity.email === null || bounded(identity.email, 254)) || typeof identity.email_verified !== 'boolean') invalid();
    else {
      profile.email = identity.email;
      profile.email_verified = identity.email_verified;
    }
  }
  // An empty seed still identifies an allowed account for a scope-minimal RP;
  // it carries provisioning intent without disclosing unregistered claims.
  return profile;
}
