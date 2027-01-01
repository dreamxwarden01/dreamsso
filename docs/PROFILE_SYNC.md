# Profile synchronization and prior login evidence

Use [migration 013](../db/migrations/013-profile-changes.sql) with the
versioned profile publisher. Relying parties (RPs) identify accounts by
issuer and subject. A username, email address or display name may change
and must never link two accounts.

## Delivery contract

The identity's `profile_revision` starts at zero. PostgreSQL increments it
once per changed row when the username, display name, avatar, email or
verification state actually changes. Case-only edits to login identifiers
count. Editing an unrelated field leaves this revision unchanged. Manual
revision changes fail. Role versions and session generations remain separate.

`account.identity_change` uses the existing authenticated event channel.
Its payload has exactly `sub`, `profile_revision` and `profile`. The revision
is a nonnegative decimal string within the signed 64-bit range. Compare it
without converting to a floating-point number. The same revision accompanies
scoped ID token claims and nonempty profile seeds on valid role grants.
An empty role seed carries no profile revision.

| Scope | Snapshot fields |
| --- | --- |
| `profile` | `name`, `picture` (a filename or null), and `preferred_username` only when assigned |
| `email` | `email` (an address or null) and `email_verified` |

A change to an invisible group sends no event to that RP. A visible change
queues the full permitted snapshot with the edit in one transaction. An
absent group leaves the RP's other fields alone. A visible null clears the
corresponding value. Receivers should reject older data and allow a previously
unseen group at the same revision. A profile update alone must never create a
session, reactivate an account or grant an application role. An application
can receive profile updates for a disabled member so administrators can still
identify that member.

## Who receives a snapshot

Only enabled, registered RPs with an events endpoint and a valid OpenID
scope grant participate. System clients and the Account portal are excluded.

- Active members with a valid current catalog role are eligible under the
  application's currently registered scopes. A personal override takes
  precedence over an organization default, then the catalog default.
  An explicit denial or a missing catalog role does not establish access.
- Otherwise the RP needs evidence of a past successful login. This includes
  locked and disabled accounts, former members and RPs without a catalog.
  Only the intersection of historically granted and currently registered
  scopes is eligible. Deleted identities and empty projections are excluded.
- A successful code exchange records the RP and the union of the two relevant
  issued scopes in `rp_login_history` in the same transaction. Session logout
  leaves the history intact. Removing the RP registration discards its rows.
  Reusing a client ID does not inherit those records.

Migration 013 can recover surviving session participants for the current
registration and retired session pairs. It skips ordinary session references
that predate the current client registration. These sources have no record of
the issued scopes. They start with an empty scope list and cannot by themselves
cause delivery. A prior grant, a provisioning seed, a local mirror row, a
logout message or an email match is insufficient evidence for a scope.
A new successful code exchange records its own scopes automatically.

## Deployment and recovery

1. Prepare a verified backup of the identity database, registration data,
   history, generation counters, outbox, receiver state and matching builds.
   Upgrade and verify each receiver's event and login readers first, including
   omitted usernames, explicit nulls and independent version comparisons.
2. During an attended window, stop old writers. Follow the
   [split-role release procedure](POSTGRES_ROLES.md) using the exact candidate
   image. Migration 013 has no online marker. Use `--maintenance` for an
   existing deployment and `--bootstrap` only for a new empty database.
   Migration 012 is also required. Keep historical scripts and checksums intact.
3. Verify the schema, runtime grants, profile updates and real delivery
   receipts per destination. A successful enqueue only confirms durable work.
   Use the prior-login import below only for independently verified gaps.
4. On a failed migration, inspect the ledger before retrying. After commit,
   preserve the new schema and data. Use a compatible recovery image that
   understands nullable usernames, the history table and profile revisions.
   Pause affected writers if no compatible image is available. Never reset a
   counter, copy an old profile over a newer identity or revert a sent event
   by restoring the database. Correct the authoritative data and reconcile
   delivery under the current scopes.

## Optional one-time import

An authorized operator can establish missing history for **one verified RP
registration per batch**. This is a local maintenance command. It does not
contact the RP or accept a database URL, destination URL or credentials in
its arguments. The evidence is the operator's attestation. The importer
does not independently authenticate the source database or manufacture an
RP signature.

Confirm the source RP, the SSO issuer, the current registration and each
historical scope through a trusted, read-only audit. Export only subjects
known to have signed in successfully under that registration. Exclude
provisioned-only users, ambiguous legacy rows and unproven scopes. Split
subjects into separate batches when the proven scopes differ. If the scope
history is unknown, wait for a new login.

Keep the inputs outside the checkout on protected storage. Use a private
directory owned by the job UID with mode 0700. Both files must be regular,
single-link files owned by that UID with mode 0400 or 0600. Mount them
read-only at a canonical absolute path without symlinks.

- `subjects.txt` contains 1–500 distinct lowercase UUIDs, one per line,
  including a final LF. Do not include a header, spaces or extra columns.
- `attestation.json` contains one compact UTF-8 JSON object with the exact
  fields below. A single trailing LF is optional. Duplicate keys and extra
  fields are rejected.

| Field | Required value |
| --- | --- |
| `v` | The number `1` |
| `source` | `verified_successful_oidc_logins` |
| `issuer` | The exact, independently checked SSO issuer |
| `client_id` | The single verified registered client ID |
| `registered_at` | That registration's creation timestamp in UTC, with six fractional digits and a trailing `Z` |
| `granted_scopes` | A nonempty array of distinct, proven `profile` and/or `email` values |
| `subjects_sha256` | Lowercase hex SHA-256 of the exact bytes of `subjects.txt` |

For the timestamp, use the current SSO registration in a trusted read-only
session. The psql variable `client_id` must identify the verified RP.

```sql
SELECT to_char(created_at AT TIME ZONE 'UTC',
               'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS registered_at
FROM oauth_clients
WHERE client_id = :'client_id' AND disabled_at IS NULL AND NOT is_system;
```

Use a disposable Linux job with the validated SSO image, the existing split
runtime environment, explicit `ISSUER`, the normal KEK admission materials
and private database access. Keep DBA, migration and key-maintenance logins
out of this job. Follow the [host maintenance lock handoff](KEK_MAINTENANCE.md#command-sequence-and-external-maintenance-lock)
for the read-only update lock and admission mounts. Keep the root-controlled
HOLD across preview and application. The job checks the exclusive lock,
runtime identity, KEK admission and migration ledger before reading evidence.
It never clears the hold or runs schema changes.

Run the default read-only preview and check its aggregate counts against the
audited export. Keep the returned confirmation digest private.

```sh
node dist/scripts/import-rp-login-history.js "$client_id" "$private_directory"
```

After independent approval, supply the preview's exact `confirmation` for the
same protected inputs and registration.

```sh
node dist/scripts/import-rp-login-history.js "$client_id" "$private_directory" --apply "$confirmation"
```

The command rejects a mismatched issuer, registration timestamp, client,
file digest, missing or deleted subject, disabled destination, empty scope
intersection or changed confirmation. It stores only newly proven scopes
still registered for that RP. It does not change access. The history update
and corresponding notifications to this one RP commit together. The normal
recipient rules above govern the snapshot. Repeating the same evidence skips
already recorded scopes. It does not generate another delivery.

If the outcome is unclear, inspect the history and outbox before retrying.
Run a fresh preview after any input or client change. A rejected batch never
requires deleting history or editing event receipts. Confirm actual delivery
separately. Remove the private export and temporary job under the operator's
retention policy, then release the host hold through its original coordinator.
