# Register a client in the signing directory

Use **Admin → Clients** to pair a new application with an existing DreamSSO
issuer. A compatible relying party (RP) can join without changing the issuer's
initial trust file, restarting DreamSSO or rotating every other app's key.
For the first SSO and Account installation see [PQ installation](PQ_INSTALL.md).
For operator-managed records see [Directory operations](PQ_PEERS.md).

## Before registering

- Use a unique lowercase client ID, the application's HTTPS hostname and
  its ML-DSA-87 public directory root. Keep production and development keys
  separate. The RP also needs the trusted SSO root before its first exchange.
- A registered hostname can resolve through internal DNS to a private IPv4
  address or an IPv6 ULA. Use a server certificate trusted by the caller.
  Loopback, link-local, literal addresses and redirects are rejected. Icon
  downloads keep their separate public-address checks.
- Each service follows its configured mTLS setting. If the edge requires a
  client certificate, configure the corresponding sender. An enabled but
  unusable identity blocks the call. Directory signatures are always required.
- Use an administrator with `org.siteSettings.sso` and a recent strong
  verification. Directory changes require verification even when the general
  admin step-up setting is off. After reauthentication, review the root again.

## Pair the app

1. Choose **Register client** and enter the client ID and hostname.
2. Choose one public root source.

   | Source | Action |
   |---|---|
   | **Fetch from jwks_uri** | Enter an HTTPS URL on this host, normally `https://<client-host>/pq-directory/v2/jwks`. Select **Fetch**. Use a direct path without credentials, port, query or fragment. The first fetch relies on authenticated HTTPS. |
   | **Paste public JWKS** | Paste one public ML-DSA-87 root JWK, or a JWKS containing exactly one such key. The RP can be offline. The browser and SSO check the key locally. Never paste private material, a certificate or an ML-DSA-65 business key. |

3. Check the root fingerprint, fill in the client settings and select
   **Register & pin root**. Saving uses the exact root you reviewed. Changes
   to unrelated settings do not require another fetch. A manual fingerprint
   comparison through an independent channel is optional on initial Fetch.
   The confirmation itself pins the displayed identity. Verify pasted roots
   through the trusted channel that supplied them. Replacement has separate
   requirements.
4. **Awaiting first contact** means registration is complete. Configure the
   RP and activate its signing key. DreamSSO checks the signed directory and
   readiness proof in the background after registration or re-enabling.
   Failed checks retry after 5, 10, 20 and 40 seconds, then once per minute
   while the RP remains eligible. After restart, pending peers are rediscovered
   and retry delays start over. Up to four background checks run concurrently.
   **Refresh keys** runs an explicit check. A first login can also initiate or
   join a check. Wait for **ML-DSA-65 · v2** before opening sign-in to users
   with short client timeouts.
5. **Pending registration** is reserved for an interrupted registration with
   only a pin. Complete the missing client fields to resume offline. The stored
   pin stays fixed. Finish role synchronization and test sign-in from the RP.

While activation is pending, events remain queued in order without consuming
delivery attempts. A verified signing key wakes the queue, preserving previous
failures and retry deadlines. Once ready, ordinary signing, transport and
receipt failures still count. Existing dead letters require separate review.

## Manage an existing registration

**Admin → Signing keys** shows the SSO's own ML-DSA-87 directory root
fingerprint, epoch and public URL. This fingerprint matches the operator
`local-status` result. A business key ID or a hash of the JWKS file cannot
substitute for it. The same page shows [rotation progress and emergency
revocation](SCOPED_DIRECTORY.md#sso-signing-key-rotation).

**Replace root** is available on disabled non-system RPs with strict scoped
directories. Both originally static and web-managed registrations retain the
client ID, roles and grants. Use the [replacement guide](ROOT_TRANSITION.md).
On a planned change verify the transition signed by both roots. For recovery,
independently verify the new fingerprint. The app stays disabled afterward.

**Refresh keys** verifies the signed directory using the existing pin.
Routine signing-key changes follow that pin automatically in both source
modes. An unexpected root change needs separate verification and does not
replace the original root. If a request times out, reopen **Clients** and
check both pending and registered entries before starting another operation.

If upgrading a deployment with a previously disabled static RP, reconcile
its directory suspension before using the new controls. Submit the existing
Disable operation again under administrator verification. This also repairs
a SQL disable that completed before directory suspension. An earlier staged
rotation must finish before disabling a static peer it still needs.

**Disable** stops application access while preserving the trust binding.
For a strict v2 client this also suspends directory signing. **Enable** restores registration offline.
The next business exchange rechecks the web-managed peer. To retire a
web-managed identity, disable it first and use **Delete**. Deleting also
removes its grants. **Retire identity** cancels a pending registration.
Retirement is permanent. A retired ID or root cannot be registered again.

For an application with a previously installed static pin, the administrator
can continue using the existing verified identity. Retiring a static pin still
requires the operator procedure. Existing **Legacy JWKS settings** remain
available on migrated clients. They store compatibility metadata and cannot
replace the directory root. The public `/pq-directory/v1/jwks` endpoint
contains operational keys and cannot be used as the root feed.

## Same-origin admin API

Use the authenticated admin session and the CSRF header on every mutation.
Responses contain public metadata. Never log review tickets, session data or
raw requests.

- `GET /admin/api/clients` returns registrations and the directory inventory
  when enabled. A web-managed pending identity has `managed: true`, an active
  directory record and no matching OAuth client.
- For URL mode, send `client_id`, `hostname` and
  `directory: {mode: "uri", jwks_uri}` to `POST /admin/api/clients/directory/review`.
  It returns the issuer, origin, anchor epoch, fingerprint and a ticket.
  The session-bound preview expires after 12 hours. Changing the client ID,
  hostname or source requires a new fetch.
- Submit the full form to `POST /admin/api/clients` with either
  `directory: {mode: "uri", jwks_uri, ticket}` or
  `directory: {mode: "paste", jwks}`. Paste skips the preview endpoint.
  Both return HTTP 201 with a client and peer. A peer can have `ready: false`.
  An exact retry can observe a completed registration. Omit `directory`
  only to use an existing pin.
- `POST /admin/api/clients/:id/directory/refresh` verifies a registered and
  enabled peer and returns its current status.
- `POST /admin/api/clients/:id/disable` and `POST /admin/api/clients/:id/enable`
  apply to registered clients. For `DELETE /admin/api/clients/:id`, send
  `{"pending":true}` only for an identity with no OAuth row. The server rejects
  pending deletion if another administrator has completed registration.

- For a disabled RP, `POST /admin/api/clients/:id/directory/review` previews a
  replacement URL. The ticket is bound to the current fingerprint and trust
  generation. Paste skips that step. Submit the confirmed replacement with
  `POST /admin/api/clients/:id/directory/replace`.
- `GET /admin/api/keys` returns the issuer root and per-app rollout state.
  `POST /admin/api/keys/rotate` starts a rollout. Emergency
  `POST /admin/api/keys/revoke` takes the exact business key ID in both
  `kid` and `confirm`. Both mutations take a unique UUID `operation_id`.
  A 409 indicates a definite state conflict, including an unfinished
  previous migration or a full key ring. A 202 response confirms acceptance.
  If it includes `refreshRequired`, read the current status. If it also includes
  `auditPending`, reconcile the recorded request with the published revocation
  before closing the incident. Inspect progress before retrying an
  uncertain outcome. Do not reuse the operation ID for another action.
