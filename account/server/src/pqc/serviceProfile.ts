import { requirePqc } from './errors.js';
import type { SignaturePurpose } from './types.js';

export type ServiceProfile = 'sso' | 'account' | 'videosite' | 'dreamproxy';
const profiles: Record<ServiceProfile, readonly SignaturePurpose[]> = Object.freeze({
  sso: Object.freeze(['oidc-id-token', 'oidc-access-token', 'event-envelope', 'event-receipt', 'access-state-reply', 'verdict', 'key-control'] as SignaturePurpose[]),
  account: Object.freeze(['client-assertion', 'event-receipt', 'key-control'] as SignaturePurpose[]),
  videosite: Object.freeze(['client-assertion', 'event-envelope', 'event-receipt', 'access-state-query', 'key-control'] as SignaturePurpose[]),
  dreamproxy: Object.freeze(['client-assertion', 'event-envelope', 'event-receipt', 'access-state-query', 'key-control'] as SignaturePurpose[]),
});
/** The application composition supplies a source literal. Never select this
 * profile using an HTTP field, token claim or mutable environment setting. */
export function requiredSigningPurposes(profile: ServiceProfile): readonly SignaturePurpose[] {
  requirePqc(Object.hasOwn(profiles, profile), 'service_profile_invalid'); return profiles[profile];
}
