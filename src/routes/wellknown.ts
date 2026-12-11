import { Router } from 'express';
import { config } from '../config.js';
import { currentPqRuntime } from '../pqcBootstrap.js';

export const wellKnownRouter = Router();

wellKnownRouter.get('/.well-known/openid-configuration', (_req, res) => {
  const i = config.issuer, pq = currentPqRuntime() !== null;
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.json({
    issuer: i,
    authorization_endpoint: `${i}/authorize`,
    token_endpoint: `${i}/token`,
    userinfo_endpoint: `${i}/userinfo`,
    jwks_uri: `${i}${pq ? '/pq-directory/v1/jwks' : '/jwks'}`,
    end_session_endpoint: `${i}/logout`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
    id_token_signing_alg_values_supported: [pq ? 'ML-DSA-65' : 'EdDSA'],
    token_endpoint_auth_signing_alg_values_supported: [pq ? 'ML-DSA-65' : 'EdDSA'],
    subject_types_supported: ['public'],
    scopes_supported: ['openid', 'profile', 'email'],
  });
});
