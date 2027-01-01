# DreamSSO

A self-hosted **OpenID Connect identity provider** with a companion **account portal** and **admin
console**, built for a single-organization, role-based deployment. It is the identity layer that the
[videosite](https://github.com/dreamxwarden01/videosite) relying party (and future apps) authenticate
against.

## What's here

| Path | Component | Stack |
|---|---|---|
| `src/` | **SSO** — the OIDC IdP. Owns the database (Postgres) and the session/challenge cache (Redis). | TypeScript, Express, [jose](https://github.com/panva/jose) |
| `admin-ui/` | **Admin console** — clients, keys, mTLS, settings, org management. | React SPA |
| `account/` | **Account portal (BFF)** — the end-user self-service app the SSO points users to. A *thin* proxy: no database, no KEK. | TypeScript server + React SPA |
| `migrate/` | **Identity migration** — imports an existing app's local users into the SSO (`sub` = UUIDv7). | Node + SQL |
| `db/` | SSO database schema. | SQL |
| `docs/` | Architecture, security (OpenAPI/API-Shield, S2S/mTLS map), and the production migration plan. | Markdown |
| `scripts/` | End-to-end test suites (setup, admin/org, MFA, step-up, key rotation, …). | tsx / node |

## Architecture

- **Single org, role-based RBAC** (not multi-tenant): `superadmin` / `admin` / `standard_user`, plus
  per-user permission overrides and per-app role catalogs.
- **The SSO owns identity and effective app-role assignments.** Each relying party owns its role
  catalog, defines what those roles permit, and enforces access in its application.
- **Signing directory.** In directory mode, [register an RP](docs/ADMIN_DIRECTORY.md)
  by fetching its ML-DSA-87 public root over authenticated HTTPS or pasting the
  public JWKS offline. The confirmed root binds the RP identity. ML-DSA-65
  business signing keys rotate independently. Existing Ed25519 clients use
  the legacy configuration only where that profile is explicitly enabled.
- **Two-key auth split.** The RP/BFF private key does client authentication (`private_key_jwt`) and
  the signed back-channel event envelope; a separate per-user access token authorizes the portal's
  `/account/*` resource API. These resources require a token issued to the configured account
  client; other RPs continue to use `/userinfo` for profile claims. Registered scope limits apply
  during authorization and code exchange.
- **Session-bound access tokens.** Account resources and `/userinfo` check the current identity,
  client and original SSO session on every request. Logout invalidates that session's bearer
  access; inactive accounts and disabled clients are denied even before token expiry.
- **Suspension ends unfinished sign-ins.** Login transactions, MFA, passkey challenges and
  one-time registration/reset sign-in tickets retain their original server-issued flow marker.
  Account lifecycle changes invalidate older markers; restoring an account requires a new
  sign-in. Session creation checks this boundary under the same identity lock used by
  suspension, and sends its cookie only after a confirmed commit. Previously ended sessions
  are not restored. Session and email-code records are also bound to the account lifecycle,
  so surviving records cannot become valid again when an account is reactivated.
- **The account portal is a thin BFF** — a Redis session cache plus an HTTP proxy to the SSO. It holds
  no database and no key-encryption key; its only persistent state is a few local files.
- **Step-up MFA** (TOTP / passkey) is tiered and enforced server-side per surface; sensitive
  operations demand a fresh sudo window.
- **First-run installers.** Each app boots unconfigured behind a token-locked `/setup` (or `/install`)
  wizard and adopts its configuration in-process — no hand-edited `.env` required.

## Database deployments

Configured servers verify migration history before accepting requests. Use the
[PostgreSQL roles and release guide](docs/POSTGRES_ROLES.md) for upgrades,
separate migration credentials, first-time adoption and failure recovery.
The legacy unconfigured wizard still supports local setup. The separate
[KEK maintenance procedure](docs/KEK_MAINTENANCE.md) and
[offline inventory](docs/KEK_INVENTORY.md) use dedicated roles. Routine
releases never enroll or change keys.

## Getting started (local dev)

```bash
cp .env.example .env            # or leave it out and let the /setup wizard write it
docker compose up -d postgres redis   # infra
npm install && npm run dev            # SSO on :3000 (tsx watch)
```

Then open the SSO, which boots into its first-run `/setup` wizard (the token is printed to the
console). The account portal (`account/server`, `PORT=4001`) and its own `/setup` wizard follow.
The S2S API schemas (for Cloudflare API Shield) live in [`docs/security/`](docs/security/).
Redis 6.2 or newer is required for atomic authorization-code consumption. The account portal's
public URL must match its browser origin; authenticated writes enforce that origin, including
for binary uploads. When no public URL is set, the registered redirect URI supplies the origin.

## Tests

Image publication runs on main pushes or an explicit manual build. Every build
uses a unique `sha-<commit>-<run>-<attempt>` candidate tag. Manual builds never
update `latest`, including when main is selected. Main pushes are serialized and
promote their built digest only while their commit is still the current main
head. A feature-branch push does not publish images.

```bash
npm run typecheck
npm run test:events              # Synthetic role/event and HTTP regressions
npm run test:auth-security       # Resource boundaries, code redemption and BFF regressions
npm run test:events:db           # Disposable local PostgreSQL and Redis integration tests
```

Database tests use the `orbstack` Docker context by default. Set
`DREAMSSO_TEST_DOCKER_CONTEXT` to select another context. The runner creates its
own database and credentials and removes the container afterward. Feature scripts
under `scripts/` may require a separately configured test instance.

Existing rate policies remain fixed in code: registration/email verification share five sends
per recipient window, public password reset allows three, email OTP allows twenty per user,
and Account step-up shares five attempts per 120 seconds. Mail windows start at their first
admission rather than at midnight. Redis counters preserve their deadlines and admit/refund
atomically; a refund is tied to its original reservation and never removes the cooldown.
An unknown delivery result retains its charge. Committed invitation jobs and provider failures
after OTP issuance retain their existing charging behavior.

Login MFA and reset proofs reserve their five comparison slots before verification. A bounded
set of in-flight claims lets the last valid comparison finish and permits only one successful
completion. A weaker step-up proof cannot clear a stronger attempt, and an old completion
cannot clear a newer window. Redis command retries are idempotent while the reservation is
outstanding; raw command replay after release/expiry is not an application retry contract.

Mail compensation after a confirmed SQL rollback is best-effort and tracked through orderly
shutdown, including late Redis replies. Unknown commits, hard process loss and unavailable
cleanup retain charges conservatively; this is not a durable cross-store mail ledger. Internal
reservation receipts must never be returned in browser responses. Do not run old counter
writers alongside this version during deployment. Central configuration, additional actor/IP
policies, audit history and manual relief remain separate work.

Migration `009-login-flow-generation.sql` adds the login-flow ordering sequence and identity
cutoff. Existing active sessions remain valid, but pre-upgrade unfinished login transactions,
reset links and sign-in tickets must restart because they have no flow marker. Apply the
migration with the new SSO version; do not keep old session-issuing processes serving alongside
it. The flow sequence and identity cutoff are authentication state, not rate-limit counters.
If migrations use a different PostgreSQL role, grant the runtime role the required sequence
`USAGE` before reopening traffic. Preserve `CACHE 1` and `NO CYCLE` on the flow sequence.

After restoring PostgreSQL, promoting a replica, or recovering lost asynchronously committed
state, restore authentication stores as one
security boundary before reopening traffic. Retire outstanding Redis login transactions,
reset proofs/challenges/tickets and registration handoff receipts; these are the `txn:*`,
`pwreset:tok:*`, `pwreset:user:*`, `pwreset:pk:*`, `pwreset:ticket:*` and `reg:handoff:*` families.
Invalidate restored master sessions and retain or reconstruct the required RP logout intents.
Retire stored email one-time codes as part of the same authentication recovery.
Reseed the login-flow sequence above every restored identity cutoff and stored session marker,
without lowering an already higher sequence. Mail-rate counters are outside this recovery scope.

## Invitations and sign-up

The account portal's Organization area manages single-use invitations with a role,
optional recipient email and a short note. Choose **Email invitation** or **Copy link /
invitation code**. Invitations default to 72 hours; the portal offers 24-hour, 3-day,
and 7-day presets. A shared link still requires mailbox verification. New invitations to already
registered addresses are rejected. Multiple invitations to an unregistered
address can coexist. Self-service registration creates a verified email login with
a display name. The optional username stays NULL until the member sets one.
Existing usernames and active email addresses retain case-insensitive uniqueness.

A member without a username can choose one in Profile after the usual identity
check. Only an authorized user can subsequently rename it. A username cannot
be removed, and an email-only account must keep its login address. Admin-created
and initial setup accounts still require a username. Existing clients with
a previously opened registration form can submit a valid chosen name.

### Optional username rollout

Before enabling this release, upgrade consumers of role events to accept
a profile with `name` and `picture` but no `preferred_username`. If present,
the username must be valid. Neither a null claim nor an email substituted for
a missing username is sent. Continue using the issuer and subject for identity.

Use the maintenance migration path for 012 and 013 after backing up the database.
See [Profile synchronization and prior login evidence](docs/PROFILE_SYNC.md)
for receiver compatibility, version ordering and the optional history import.
Keep an application build that understands the new migration and nullable
identities available for recovery. Once accounts have been created without
names, do not roll back to readers that require names. Do not synthesize aliases
or restore old snapshots over new accounts to undo the rollout.

### Passkey account labels

New passkeys prefer the verified email and use the username for accounts
without a verified email. The display name is independent. The user handle is
still the UTF-8 encoding of the subject, and the device label is managed
separately. Existing rows start as `legacy`. The stored label source records
the initial naming policy, not the current contents of a password manager.

On successful interactive sign-in and authenticated Account security reads,
accounts with a new credential can request a WebAuthn user-details update.
This can update older passkeys belonging to the same account. No signal is sent
for legacy-only accounts. Providers and hardware keys can retain old labels.
Availability of the Signal API is never a condition for login.

### Invitation lifecycle

An email supplied at creation is fixed. Otherwise, the first accepted registration-email
request binds the invitation to that address; changing it requires a new invitation.
Resending keeps the original deadline. Revocation, expiry, deletion of the offered
role, or loss of the creator's invitation authority prevents an unused invitation
from completing. Existing accounts are unaffected. Account creation, role assignment
and invitation consumption commit together.

Mail status is separate from invitation status: queued or sending does not mean
sent, and sent means the provider accepted the message. Failed or uncertain sends
remain visible and can be explicitly retried. A send failure does not revoke the
invitation. Management requests use request IDs so a response retry does not create
a second invitation or queue a second send. Registration email requests wait for the
provider result; an unconfirmed request can be retried with its existing ID.

Administrator-initiated mail explicitly presents an invitation; recipient-requested
mail presents the next registration step. The durable mail job determines this
wording. Templates share one action, mobile-readable inline styles and a single
footer. Expiry is a short approximate duration at sending time (for example,
“about 3 days” or “about 53 hours”), calculated from the original deadline on a
resend. Mail contains no absolute UTC timestamp or explanation of resend rules;
the backend continues to enforce the exact deadline.

The successful registration handoff navigates immediately. A duplicate welcome
request can continue for 60 seconds only when its hashed-ticket receipt matches
the exact live SSO session and subject created by the first redemption. It does
not authenticate a second time or refresh the receipt. Missing, revoked or
mismatched sessions still fail closed; HEAD never consumes a sign-in ticket.

The list provides All, Current and History views, server-side search and sorting,
and pages of 10, 25 or 100 records. Used, expired, revoked and invalid invitations
remain in history. Invitation IDs and codes can be displayed; mailbox verification
links remain private to the recipient.

## Role synchronization

Relying parties publish persistent, versioned catalog snapshots. Role updates and
their outbound notifications share a PostgreSQL transaction, so delivery can
resume after a worker restart or temporary receiver outage. Retries preserve the
event ID and payload while refreshing the signed envelope.
Version 1 requires `204 No Content` for processed or duplicate batches.
Version 2 requires a signed completion receipt. A signed rejection of a batch
triggers individual retries to isolate the event that failed.

During account creation only applications with an active grant receive a
role event. An individual edit notifies only the applications whose
effective role changes. Editing a role default affects only members
who inherit it from that role. Any personal override, even an explicit
denial, takes precedence. A missing previous notification for an unrelated
application does not trigger an initial event during these edits.
A role missing from the application catalog and an explicit denial both
mean no access. Applications still receive revocations of prior grants.
Initial catalog adoption, explicit reconciliation and account lifecycle
events retain their own recipient rules. A denial can include a subject ID and authority version
without a profile. Both event protocols send only to the registered URL.
A redirect does not acknowledge delivery or change the recipient.

Deleting a disabled application registration removes that application
from the logout recipients of existing sessions. New registrations also
discard stale references to their ID left by older removals. This does
not end the sessions or affect other recipients. Re-enabling an existing
registration is separate from creating a new one.

Disabling a client or removing its events endpoint pauses delivery without
consuming retry attempts. Re-enabling a configured client or changing the
endpoint of an enabled client queues eligible sign-outs and current access
state. Current role snapshots replace older role notifications.

Sign-outs that received a signed rejection or failed encoding require manual
recovery. Check the warning under **Admin → Clients**, correct the issue and
select **Resync access**. A successful request queues work. Check delivery
separately. See [Recover failed sign-outs](docs/SIGN_OUT_RECOVERY.md).

`account.roles_change` carries `sub`, `role_id`, `authority_epoch`,
`authority_revision` and the current `account_status`. Status changes advance the
same authority revision even when the role stays unchanged. The revision is a decimal string; receivers track it per
subject within its epoch. ID tokens carry the corresponding `app_role_epoch` and
`app_role_revision` claims. Signed access-state queries return the same metadata
in response headers without changing the JSON body. See the
[service-to-service API](docs/security/openapi-sso-s2s.yaml).

Initial adoption of versioned catalogs requires the SSO schema first. For the
account-status extension, update receiving applications before enabling the new
publisher. Update client-assertion issuers before enforcing signed operation claims. Preserve
catalog and authority metadata with database backups; a foreign epoch requires
explicit recovery. The migration requests a fresh catalog and republishes current
roles during reconciliation. It does not reconstruct previously lost history.
After receivers adopt versioned authority, rolling back the SSO alone can prevent
sign-in; coordinate rollback across the identity provider and its relying parties.

## Session revocation and client assertions

Session deletion and its logout outbox entries commit together. Receivers acknowledge
logout only after effects complete and retain terminal SSO-session markers, so a late
callback cannot reopen a revoked session. Normal local-session replacement remains
separate. These revocation records belong with the application's session state in backups.

Current-session step-up and retention parameters must match the authenticated
access token's SSO session ID. A different session owned by the same account cannot
supply its proof or be substituted as the current session. Explicitly targeted session
administration remains separate from this check.

Client assertions include `iss = sub = client_id`, integral `iat` and `exp` within a
120-second lifetime, a fresh `jti`, and signed `method` / `path` claims matching the
request. Existing issuer or token-endpoint audiences remain supported. A nonce is
single-use across authentication endpoints; callers create a new assertion for each
attempt. Key or replay-storage failures return an unavailable response rather than
accepting the request.

## Security

Secrets (`.env`, private keys, certs, client keys, installer tokens) and real user data
(`users.ndjson`, DB dumps) are git-ignored and must never be committed. Report anything sensitive that
slips through by rotating the affected secret first.


### Post-quantum signing and client enrollment

Use [directory-only installation](docs/PQ_INSTALL.md) for a new SSO and Account
pair. For another application, follow [web enrollment](docs/ADMIN_DIRECTORY.md)
and the [scoped protocol guide](docs/SCOPED_DIRECTORY.md). The
[offline operator procedure](docs/PQ_PEERS.md) remains available for the
original static trust records.
The [signing key rollout guide](docs/SCOPED_DIRECTORY.md#sso-signing-key-rotation)
covers independent activation, the signing grace period and emergency revocation.
Use the [root replacement procedure](docs/ROOT_TRANSITION.md) to retain the same
client ID after a planned root change or recovery. The SSO root fingerprint and
public root URL are available under **Admin → Signing keys**.

The signing directory owns the trust policy. Legacy JWKS entries remain
available on existing registrations for compatibility.

### Signed backchannel compatibility profile

The v2 protocol adds signed processing receipts. A legacy deployment can
select it before migrating its signing identities. Set `SSO_BACKCHANNEL_V2_CLIENTS` to the exact comma-separated
client IDs and select protocol `2` on those RPs only after coordinated readiness
checks. In legacy deployments unlisted clients remain on v1. Web-managed
directory clients always use v2. Neither side falls back after a failed v2
request. Stop old serving instances and allow their in-flight work to settle
before changing a pair's effective protocol. Readiness metadata reports the
configured version; it is not an authenticated key-discovery or trust signal.

Event requests use the existing form endpoint. A v2 sender settles only a valid
receipt bound to its own request token and ordered event batch. Signed permanent
rejections of a multi-event batch are retried individually before one bad event
is retained as a dead letter. Transient state conflicts, missing or invalid
receipts, unsigned errors and HTTP 204 remain retries. Existing domain inbox
digests and version fences are retained across v1/v2 transitions.

Permission snapshots use `POST /backchannel/access-state/v2` with a bounded
`application/jwt` body and signed complete response, including authority version.
Review reverse-proxy, Cloudflare and mTLS path policies for this new route before
enabling it. The v2 request is limited to 100 subjects and 64 KiB; responses are
limited to 128 KiB. Existing authority-refresh intervals are unchanged.

Account's v2 logout atomically records the event digest, revocation fence and
session removals in Redis, then waits for local AOF persistence before signing a
receipt. It requires Redis 7.2 or later, AOF and `noeviction`; a durability or
binding failure produces no success receipt. This does not promise recovery from
whole-store loss, asynchronous failover or operator rollback. The application
does not provision or alter Redis persistence.

Enabling v2 alone does not change the signing algorithm. Directory deployments
enforce the pinned policy and persistent trust floors. Keep the legacy JWKS
endpoint separate from the authenticated signing directory.

Operational limits before opting in: the sender retains its existing FIFO rule.
A persistently unavailable head can delay later batches for the retry budget,
even though receivers process every member of an already-received batch. Monitor
oldest-pending age per destination and investigate persistent 503 responses;
repair lineage/binding faults before explicit recovery. Automatic logout priority
bypass is not part of this compatibility profile. Recovery may supersede old
role/profile/settings facts with fresh authoritative snapshots; rows remain
retained, while their last error describes the latest recovery disposition rather
than an append-only error history.

V2 event identities and terminal Account session fences are retained while
manual retries remain possible. Do not independently expire these records.
Monitor Redis memory/AOF capacity well before `noeviction` rejects writes; safe
retirement requires coordinated issuer/client decommission or proof that the
source retry horizon is closed. Automated archival is not implemented here.
