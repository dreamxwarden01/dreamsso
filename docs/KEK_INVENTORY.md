# Offline KEK inventory and synthetic recovery

This is an inspection tool for a quiesced copy of an installed DreamSSO
issuer. It does not rotate keys, start the SSO application or admit traffic.
A clean inventory is only one input to a maintenance decision.
The separate [offline maintenance lab](KEK_MAINTENANCE.md) exercises
key changes, rollback and crash recovery on generated data.

## Rehearse without production data

Use Node 26.15, the locked development dependencies, tar and a local Linux
Docker engine. Run from the SSO repository root.

```sh
npm run test:kek
npm run test:kek:restore
```

The default Docker context is `orbstack`. Set
`DREAMSSO_TEST_DOCKER_CONTEXT=default` for a local default engine. The runner
requires a Unix socket and preloaded images. See the pinned Node and
PostgreSQL references in [the runner](../tests/run-kek-rehearsal.mjs)
and the Redis reference in [the Redis fixture](../tests/fixtures/kek-redis.mjs).
It does not pull images. It accepts no deployment files, database URLs,
key values or input backups.

The runner creates temporary containers with networking disabled, no
published ports and no host bind mounts. PostgreSQL listens on a Unix
socket. Redis listens only inside its isolated network namespace. Test
writers create synthetic fixtures using the SQL schema, existing sealing
format, provisioning and rotation libraries. The key is generated for this
run and passed separately from the archives. No application or delivery
worker starts.

1. Inspect a read-only PQ mount and a restricted PostgreSQL snapshot.
   Compare source file bytes, modes and selected database rows before and
   after inspection. Save a custom SQL dump, PQ archive and Redis RDB.
2. Remove the source containers and volumes. Verify each archive against
   the independent in-memory run manifest before using it in a fresh lab.
3. Restore into an empty cluster in one transaction, reapply a restricted
   reader role, restore PQ state and Redis, then run the same CLI. Compare
   logical SQL contents including a pending event, original directory bytes,
   permissions, counters and Redis markers. A synthetic 15-minute replay
   sentinel retains its absolute expiry across restore. The terminal
   revocation sentinel has no expiry. No business TTL is modified.
4. Exercise missing or changed archives, an unrelated run ID, wrong key,
   unexpired registration receipt, corrupted ciphertext, missing lock or
   floor, and extra SQL privileges. Recheck a clean destination between
   faults. Dispose of the target. Failures print only fixed diagnostics.

The run manifest lives in the parent process for this rehearsal. This
tests the selected backup and restore mechanics, not the provenance of a
real backup, the recency of a live trust floor, full disaster recovery,
or the ability to switch encryption keys. Actual backup validation also
requires a protected independent record of the latest trusted state,
consistent application and RP checkpoints, recovery of the original key,
and verification of binding and runtime configuration.

## Inventory an isolated SSO copy

Build with `npm run build`. Run the compiled tool on Linux from a clean,
isolated environment. Keep service credentials, inherited application and
PostgreSQL variables, network access and writable state out of this process.
Supply four positional arguments. All paths must be absolute and canonical.

```sh
node dist/scripts/kek-inventory.js /snapshot /run/pg /run/keys/inspection.hex https://issuer.example
```

- Mount the snapshot read-only. It contains `trust/pins.json` (root-owned,
  read-only), and the complete `state/` directory (0700, files 0600) owned
  by the inspecting UID. Preserve the original locks, witnesses and v1
  checkpoints. Use a separate isolated process for each run. The shared
  durable reader may sync existing files. It creates no locks or state.
- Supply the expected public issuer from a trusted independent source.
  Provide the KEK in a separate protected regular file, 0400 or 0600,
  containing exactly 64 hexadecimal characters and an optional final LF.
  Never supply the key itself as an argument. Do not use an application
  environment file as the input.
- Restore PostgreSQL into a disposable isolated cluster. Use the local
  socket directory for port 5432, database `sso_kek_inventory` and a dedicated
  non-owner login `dreamsso_kek_reader` with no memberships, database CREATE or TEMP
  privilege or public schema CREATE privilege. Permit only SELECT on
  `signing_keys`, `totp_credentials`, `email_otps`, `email_change_operations`,
  `invitation_mail_jobs`, `settings` and `registration_completions`. Configure
  local socket authentication for that role in the isolated environment.
  Do not change the source application database or grant the tool production
  access. The CLI uses a repeatable-read, read-only transaction and rolls
  it back on completion.
- On an enrolled copy, restore the separately authenticated `control/`
  directory read-only and grant the reader SELECT on `dreamsso_role_profile`
  and `sso_kek_epochs`. The reader verifies the current selection and release
  before reporting success. Before enrollment no control directory is expected.
- An offline copy using a different database name can use `--connection-file`
  instead of the socket argument. Supply only `DREAMSSO_DB_MODE=split` and
  `DREAMSSO_KEK_INVENTORY_URL_FILE` pointing to a protected 0400/0600 regular
  file with the dedicated reader URL. Never use the maintenance, runtime,
  DBA or migration login.

The single JSON report includes aggregate counts, fixed blocker codes and
`snapshotConsistency: "external"`. It does not contain row identities,
digests, key material, file paths or raw database errors.

| Exit | Status | Action |
|---|---|---|
| 0 | `checked` | The known KEK-dependent objects passed their local checks. Verify the external backup manifest separately. |
| 2 | `blocked` | An operation is in flight or needs reconciliation. Use its normal workflow before taking another snapshot. |
| 1 | `incomplete` | Stop. Check the input, access, schema, integrity and backup pairing. Counts may be partial. |

Registration receipts are checked for timing and shape only. Their HMAC
cannot be reconstructed without the original request. A pending mTLS key
can be parsed but there is no retained CSR to compare. Decryption failure
alone cannot distinguish damage from a key mismatch. Unknown encrypted
column conventions, custom state files or historical recovery artifacts
require manual review. Do not remove objects to obtain a clean report.

The CLI does not query Redis, validate a live host clock, test real peer
reachability, or prove that independently valid files and rows came from
one checkpoint. Those checks belong to a separate recovery procedure.
