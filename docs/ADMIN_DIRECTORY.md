# Register a client in the signing directory

Use **Admin → Clients** to pair a new application with an existing DreamSSO
issuer. A compatible relying party (RP) can join without changing the issuer's
initial trust file, restarting DreamSSO or rotating every other app's key.
For the first SSO and Account installation see [PQ installation](PQ_INSTALL.md).
For operator-managed records see [Directory operations](PQ_PEERS.md).

## Before registering

- The RP needs a unique lowercase client ID, a public HTTPS hostname on port 443,
  its own ML-DSA-87 directory identity and the trusted SSO identity. Start its
  directory listener before pairing. Use separate identities for development
  and production.
- Allow authenticated challenge and readiness traffic in both directions.
  Check the SSO outbound mTLS certificate and the RP's HTTPS certificate.
  The fetcher checks the original hostname and uses a validated public DNS
  address for each connection. It rejects mixed public/private results,
  redirects and browser challenges.
- By default, new directory registrations use the configured WebAuthn RP ID
  as the site boundary only if that ID also covers the SSO hostname. For
  separate sites, an operator can authorize additional exact HTTPS origins
  in the comma-separated `SSO_DIRECTORY_BOOTSTRAP_ORIGINS` setting. Entries
  contain no path, trailing slash or wildcard. Restart to apply environment
  changes. Both input modes enforce the same destination policy.
- Use an administrator with `org.siteSettings.sso` and a recent strong
  verification. Directory changes require verification even when the general
  admin step-up setting is off. After reauthentication, review the root again.

## Pair the app

1. Choose **Register client** and enter the client ID, hostname, callback
   paths, events path, scopes and other client settings from the RP.
2. Under **Signing directory**, choose one source.

   | Source | Action |
   |---|---|
   | **Fetch from jwks_uri** | Use the client's root JWKS URL, normally `https://<client-host>/pq-directory/v2/jwks`. Select **Fetch & verify**. The URL must use the registered hostname and a direct HTTPS path, with no credentials, port, query or fragment. |
   | **Paste public JWKS** | Paste one public ML-DSA-87 root JWK or a JWKS containing exactly one such key. Select **Verify key**. Never paste a private key, a client certificate or an ordinary ML-DSA-65 signing key. |

3. Check the hostname, ID and displayed root fingerprint against the intended
   application. The first fetch relies on HTTPS and mTLS. A signed challenge
   proves control of the proposed root. Anyone who can impersonate the
   intended endpoint during that first contact could present a different root,
   so use an independent fingerprint comparison when that risk matters.
4. Select **Register & pin root**. The first review expires after two minutes.
   Editing the registration requires a new review. For a URL source the
   server fetches the root again and refuses a different fingerprint.
5. If a client appears under **Pending registration**, its directory identity
   is saved but sign-in is still off. Finish activating the RP's signing key,
   open the pending entry, confirm the registration fields and select
   **Check & register** or **Register client**. The final signed readiness
   check must pass before DreamSSO creates the OAuth registration. Finish
   role synchronization and test a login through the RP.

## Manage an existing registration

**Refresh keys** verifies the signed directory using the existing pin.
Routine signing-key changes follow that pin automatically in both source
modes. An unexpected root change needs separate verification and does not
replace the original root. If a request times out, reopen **Clients** and
check both pending and registered entries before starting another operation.

**Disable** stops application access while preserving the trust binding.
For a web-managed client this also suspends directory signing. **Enable**
requires a successful check of the bound application before restoring access.
If that check fails, the application remains disabled. To retire a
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
- `POST /admin/api/clients/directory/review` takes the full client creation
  fields and a nested `directory` object. Use `mode: "uri"` with an absolute
  `jwks_uri`, or `mode: "paste"` with a public `jwks` object. Keep the
  legacy top-level key fields absent or null. The reply includes the issuer,
  origin, anchor epoch, fingerprint, readiness, lifetime and a review ticket.
- `POST /admin/api/clients` confirms the same fields with the returned ticket
  in `directory.ticket`. HTTP 201 confirms a registered client. HTTP 202
  confirms a stored pin with registration still pending. An exact retry of a
  consumed ticket can observe the result without repeating the mutation.
  To finish an already pinned identity, submit the client fields without
  `directory`. This cannot introduce a new root.
- `POST /admin/api/clients/:id/directory/refresh` returns the checked peer.
  Web-managed clients can refresh only while registered and enabled. Use
  **Check & register** to complete a pending client or **Enable** to resume
  a suspended client.
- `POST /admin/api/clients/:id/disable` and `POST /admin/api/clients/:id/enable`
  apply to registered clients. For `DELETE /admin/api/clients/:id`, send
  `{"pending":true}` only for an identity with no OAuth row. The server rejects
  pending deletion if another administrator has completed registration.
