# DreamSSO account console (`account-dev.dreamxwarden.ca`)

Self-service identity management for DreamSSO users. **BFF + SPA**: an Express
backend-for-frontend (`server/`) that holds the OIDC tokens server-side and
exposes a thin JSON API, plus a Vite/React SPA (`client/`). The SSO's own
auth/login pages stay server-rendered; only this console is a SPA.

Runs **natively on the host** (like the SSO), behind Caddy:
`https://account-dev.dreamxwarden.ca` → `host.docker.internal:4001`.

## First-time setup

For new deployments with directory signing, follow the [SSO and Account installation guide](../docs/PQ_INSTALL.md).
Account allows private DNS for the pinned SSO HTTPS origin. The service and the operator
use normal HTTPS when the client certificate is unconfigured or enforcement is off.
If mTLS is enabled, a damaged or expired identity stops outbound requests. Client
certificate settings do not change the signing policy, sealed identity or activation checks.
Keep the private configuration directory persistent even without a client certificate.
It stores `account-directory.binding` beside `MTLS_STATE_FILE` (the image default is
`/config/.mtls.json`).

### Legacy development setup

```sh
# 1. Register the `account` OIDC client + mint its private_key_jwt key.
#    (writes server/.account-client-key.json — gitignored)
set -a; source .env; set +a            # PG* for the SSO Postgres
node scripts/seed-account-client.mjs

# 2. Install deps.
npm --prefix account/server install
npm --prefix account/client install

# 3. Build the SPA (the BFF serves client/dist).
npm --prefix account/client run build
```

Add a local DNS record (router or hosts) so `account-dev.dreamxwarden.ca`
resolves to this Mac, then reload Caddy (`docker compose restart caddy`).

## Run (canonical: account-dev via Caddy)

```sh
npm --prefix account/server run dev     # BFF on :4001
npm --prefix account/client run watch    # rebuild dist on change (manual refresh)
```

Open `https://account-dev.dreamxwarden.ca`. Unauthenticated requests bounce
through the SSO and back.

## Run (SPA HMR alternative)

```sh
npm --prefix account/server run dev      # BFF on :4001
npm --prefix account/client run dev      # Vite on :5173, proxies /api + /auth -> :4001
```

Open `http://localhost:5173` (the `localhost:5173/auth/callback` redirect URI is
pre-registered). Cookies are non-secure here (plain http) — handled automatically.

## Layout

- `server/src/oidc.ts` — RP plumbing (PKCE, private_key_jwt, id_token verify, userinfo).
- `server/src/session.ts` — Redis-backed server session (`acct:sess:*`); tokens never reach the browser.
- `server/src/routes/auth.ts` — `/auth/login|callback|error|logout`.
- `server/src/routes/api.ts` — `/api/me`, `PATCH /api/profile` (proxied to the SSO `/account/profile`).
- `client/` — React SPA. IA: Profile / Security / Devices / Organization (admin).

## Optional separate signing-key storage

`OIDC_CLIENT_PRIVATE_STORE_FILE` opts into an already provisioned binary store.
Leave it unset to retain the existing `OIDC_CLIENT_KEY_FILE` behavior. Keep that
legacy variable and its file unchanged. An empty, missing, malformed or unreadable
configured private store fails closed; it never falls back to the legacy file or
generates/imports a replacement. The setup wizard only validates an existing
private store when this option is set. Declaring this option seals the first-run
wizard even if the path is empty or broken; it does not make the service ready.
Until the issuer, redirect URI and selected source are present, every non-health
route returns the neutral 503 and setup/mTLS setup stays closed. Health distinguishes
missing configuration from a key-storage fault. Repair the managed configuration
rather than reopening setup. Validation precedes environment/configuration/Redis changes.

The new path must be absolute and live in a separate directory outside the legacy
directory tree. Use a separate mount, such as the optional
`compose.private-keys.example.yml` fragment. Provision the directory explicitly
with mode `0700` and service ownership; the file and persistent rotation lock use
`0600`. A directory mount is required so atomic replacement remains possible.
The image does not create a writable `/private-keys` directory without that mount.
The new mount is not part of the default image volume declaration or the legacy
image configuration. The fragment also exposes the existing legacy key read-only
and refuses to create a missing host path. Adapt its legacy target only if the
existing `OIDC_CLIENT_KEY_FILE` differs from the image default.

Explicit provisioning binds the new store to the legacy absolute path, key ID
and public-key thumbprint, and requires the same initial Ed25519 identity.
The caller must supply that expected legacy path and initial generation `0`,
with no pending operation, supplied retirement history or rotation time in any
ring. The provisioner derives currently trusted retired **public** keys only from
validated, stable legacy retirement timestamps; it does not renew their deadlines
or accept future-dated retirement metadata.
`client_key_legacy_rotation_pending` requires completing the existing legacy
operation first. `client_key_legacy_overlap_unstable` requires establishing and
reviewing a dated legacy rotation window; undated old overlap is never assigned
a new deadline by the private-store provisioner.
Every operational read validates that reference; missing, replaced or mismatched
legacy state fails closed. Later new-store rotations retain the original binding
and do not modify the legacy file. A legacy-image rollback uses only that original
identity, so it is allowed only within the approved legacy-profile window. It is
not an acceptable rollback after future PQ enforcement. Do not remove the
read-only legacy mount protection merely to make a rollback boot.
Legacy status/rotation operations may be unavailable under that read-only file
mount even while legacy signing and public-key reads remain usable.

Provisioning and replacement require Linux `flock` on one host and a local
filesystem. An identical provisioning retry may confirm existing canonical bytes;
it cannot overwrite an active or different store. Recovery of an interrupted first
publication only removes its matching owned temporary link under the same lock.
Foreign hardlinks and symlinks are not recovery candidates.
Keep the exact prepared input securely until provisioning is confirmed: link
recovery requires those original bytes, including any prepared ML key, and never
regenerates missing input. A `client_key_provision_conflict` requires review;
`client_key_rotation_unavailable` can represent a lock/worker retry. Only fixed
allowlisted codes cross the worker boundary. Matching byte-identical owned
one-link staging copies may be cleaned under the lock; unmatched files are retained.

The container format starts with a binary magic/version, followed by bounded
public metadata and length-delimited PKCS#8 private slots. It is not JSON or JWK;
even a mistaken legacy-file setting cannot make the old JSON JWKS exporter parse
it. Its checksum detects corruption and is not encryption or protection against
host compromise. Backups of this directory contain private material.

Separate Ed25519 and optional ML-DSA-65 rings are supported by the codec. Current
OIDC signing, legacy public JWKS and rotation endpoints select **only Ed25519**.
Reading a prepared ML-DSA ring does not activate it or publish it through legacy
JWKS. It is still validated on every store read: an unsupported runtime or broken
prepared ring makes the whole container unavailable, including Ed25519. Keep the
runtime pinned and verify it before upgrading. Buffer clearing is best effort;
native key objects and legacy JSON strings do not provide a complete memory-wipe
guarantee. Provisioning is an explicit operator/code operation; no startup, setup or
HTTP endpoint invokes it. Actual migration and PQ profile activation require a
separate rollout with the registered public keys and receiver readiness checked.
Removing the old private reference also requires a separate public-pin/detachment
step before eventual key retirement; this phase does not implement that step.

## Signed backchannel compatibility profile

`SSO_BACKCHANNEL_PROTOCOL=1` preserves the existing channel. Opting this RP into
version `2` also requires the matching SSO peer setting. There is no automatic
fallback from v2 to unsigned acknowledgements. This compatibility phase still
uses Ed25519; it does not activate a post-quantum signing profile.

Account v2 logout requires Redis **7.2 or newer**, AOF enabled on persistent
storage, `maxmemory-policy=noeviction`, and permission to use `INFO`,
`CONFIG GET`, `CLIENT ID`, `EVAL` and `WAITAOF`. The application only checks these
requirements and never changes Redis configuration. A dedicated connection with
reconnection disabled validates the prerequisites, atomically checks/applies the
whole batch, then requires a local AOF persistence acknowledgement before issuing
the signed completion receipt. An uncertain reply, timeout, reconnect or unavailable
persistence produces a retryable response. Terminal fences and content digests
remain until an explicit future retention/recovery policy is implemented.
In v2 mode, `/healthz` runs the same configuration/persistence readiness probe
without applying events: it returns `backchannel_ready: false` and a fixed 503
error when the probe fails. This observation is not a peer-trust or fallback signal.

Tests use disposable Redis 7.4 instances and synthetic sessions. Their tmpfs data
does not establish physical power-loss durability; the deployment gate must also
verify the real Redis volume and persistence configuration without changing it.

## Invitations

Email changes keep the current address active until verification succeeds. Each
account has one current verification request, with a fixed 30-minute deadline;
resending does not extend it. Starting a newer request, cancellation, or changing
the account’s email or security state invalidates earlier links. A successful
confirmation can be retried without applying the change twice.

Organization → Invitations supports direct email invitations and shareable links or
codes, with an offered role, optional email and a note of up to 60 characters.
The default validity is 72 hours, with 24-hour, 3-day and 7-day presets.
An address already registered to an account is rejected before a new invitation
is created or sent. Multiple invitations may target an unregistered address;
they do not reserve it against registration or account email changes.
An optional creation email is fixed; an unbound invitation binds to the address
used for its first accepted registration-email request. A different address is rejected
on that form. The emailed verification link then opens a read-only address field.

Invitations are single-use. Resends keep the original expiry; revoked, expired or
ineligible invitations cannot finish registration. Deleting the offered role or
removing the creator's invitation authority invalidates unused invitations without
changing completed accounts. All, Current and History views retain records, with
server-side search, sorting and 10/25/100-row pages.

Mail status is independent: **Queued**, **Sending**, **Sent** (provider accepted),
**Failed** or **Unknown**. Retrying an uncertain request uses the same request ID;
an explicit resend is a new operation. The share link contains the invitation code;
the mailbox-verification link is sent only to the bound address. Opening a share link
only prefills its code; recipient details are available after email-proof validation.

Registration email requests wait for the provider response. A confirmed send opens
the result page immediately; an unconfirmed request retains its ID for a safe retry.
Turnstile loads alongside the form, independently of input validity. Its completed
widget stays in place while sending, resets after a retryable rejection, and returns
after the resend cooldown.

The first registration form collects an email address. When invitation-only
registration is enabled, it also requires a code; when disabled, supplied codes are
ignored. After human verification, the SSO checks the invitation before validating
the email. There is no separate code-preflight screen.

The BFF gates anonymous email requests/resends and final sign-up with Turnstile.
The registration link fixes the verified email address. The form asks for a display
name and password. It omits the username and sends no availability checks. Older
cached forms can still check and submit a username with their registration proof.
The SSO atomically creates the account, assigns its role and consumes the invitation.
After completion, the browser follows the returned sign-in URL; a confirmed retry
can use normal sign-in without creating another account.
The success screen no longer holds a button for two seconds before navigating.
SSO tolerates a repeated welcome hop only with the same already-authenticated
session and a short-lived, session-bound receipt; genuinely unusable links are
still rejected.

Active members can choose **Set username** in Profile when their live account
has no username. Unsupported characters are flagged immediately. A short name shows an error
only on blur. A spinner appears immediately for a valid new name. The client
checks availability after one second without edits. Continue and Enter wait for
the result, including during the initial delay and retries. A green check means
the name was available at that moment. The format hint stays visible during
the check and on success. A failed request or a four-second request timeout
shows a warning and allows retrying or continuing. A known conflict blocks
submission. If the name is taken at the final
write, the dialog explains the conflict and returns to the same editable value.
Everyone confirms the spelling on first setup. Only members without rename permission see the warning
that they cannot later change their username. Both the check and the write
include the current username (null on first setup) so a concurrent change
requires a fresh review. The write uses the existing identity verification
flow. Subsequent edits require `profile.username.change`. Assigned usernames
cannot be cleared. Administrator-created accounts still require a username.

Invitation and registration emails use distinct subjects and actions. Their short
validity hint is relative to sending time, with the remaining lifetime recalculated
on resend. It is an approximation for the reader, not a change to the strict
server-side expiration. The shared email layout also covers verification, reset
and security notifications, without duplicate footer notices or remote assets.
