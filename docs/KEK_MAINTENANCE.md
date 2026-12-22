# Offline KEK generations and recovery

Deploy the compatible service, migration job and host guard before manual
enrollment. Normal upgrades never provision the KEK roles or create the
generation table. The existing split profile needs no new secret or control
mount while it remains unenrolled. Never use the rehearsal against live data.

See [PostgreSQL roles](POSTGRES_ROLES.md) and [read-only inventory](KEK_INVENTORY.md).

## Run the tests

Use the Node 26 toolchain and locked dependencies. Preload the same Docker
images as the inventory rehearsal. The runner uses the local `orbstack`
context by default. Set `DREAMSSO_TEST_DOCKER_CONTEXT=default` to select a
local default engine. It requires a Unix endpoint and never pulls images.

```sh
npm run typecheck
npm run build
npm run test:kek
npm run test:kek:restore
npm run test:kek:rotate
```

The rotation lab creates synthetic authentication data, four managed
registration states, a static peer and a pending event. A separate migration container uses only
the SQL socket and read-only control records. The tests exercise both orders
of concurrent maintenance and online DDL, a persistent intent after a crash,
no-op retries and release record mismatch. It uses fresh
containers with networking disabled, no published ports and no host mounts.
The maintenance process has a private test key directory in tmpfs. Database
WAL, PQ state and control records use separate disposable volumes. The runner
kills a test process at named checkpoints and abruptly restarts the dedicated
test PostgreSQL instance with the same volume. Only the test worker can
inject these stops. This tests process loss, database crash recovery and
repeated reconciliation. It cannot simulate lost host caches or prove
storage durability during a physical outage.

## Layout and isolation

- The maintenance UID owns the bundle, the private state directories (0700)
  and files (0600). Mount the **parent bundle**, never a single `state`
  directory or a file inside it. Directory swaps must be local and durable.
  Keep the original root-owned `trust/pins.json` read-only.
- Use a separate protected `control/` directory at the bundle root. It holds
  the current authenticated selection, release receipt, registration drain
  and any pending intent. Keep its independent recovery history outside the
  data rollback set. Ordinary services need read-only access to that mount.
  They must not see the key vault, staging trees or previous generations.
- In the offline vault, provide one protected file named `<operation>.hex`
  per operation, mode 0400 or 0600, 64 hexadecimal characters with an
  optional newline. The caller supplies a fresh random 32-byte key for a
  new rotation and retains the applicable trusted key for a return. Use
  separate escrow. Neither the command line nor the report contains key
  values. The non-secret operation ID must be a fresh lowercase UUIDv4.
- During an explicitly approved stopped window, after a successful
  split-v1 migration and verified recovery rehearsal, the independent DBA
  runs [bootstrap-kek.sql](../db/ops/bootstrap-kek.sql) through psql with
  ON_ERROR_STOP and target_database set to the expected database. Configure
  credentials separately. This step is **not** a schema release migration.
  It creates a DBA-owned, initially empty ledger and two dedicated logins.
  An empty ledger blocks startup and automatic deployment. Aborting the first
  enrollment does not restore unenrolled service. Keep the host closed and
  complete enrollment or follow a separately reviewed recovery plan.
- Only `dreamsso_kek_maintainer` gets narrow write privileges for six
  ciphertext columns, generation insertion and release. Its seven table
  MAINTAIN grants permit strong locks and other PostgreSQL maintenance
  actions. The four permitted settings keys are selected by the tool itself.
  Keep this identity offline except during attended maintenance. The
  dedicated `dreamsso_kek_reader` has SELECT only. Neither login owns the
  schema or belongs to the application owner role. The runtime and migrator
  only read the generation ledger. Require a primary with fsync and
  full_page_writes enabled. Never use transaction pooling for a session lease.
- A configured service takes a shared PostgreSQL lease **even before
  enrollment**. This consumes an extra connection. Once enrolled, both the
  control mount and corresponding SQL generation are mandatory. A managed
  process also holds a shared directory lock. State workers inherit that
  descriptor without inheriting the service environment. A lost database
  lease stops the process. The operator CLI and migration tools participate
  in admission. Initial setup and offline clock reset cannot be used to
  write an enrolled installation through a declared control mount.
- A host operator must separately fence old images, update schedules, direct
  SQL writers, automatic restarts, setup processes, and uncooperative tools.
  Drain all writers and check their children. A database lease alone cannot
  stop an old process that never acquired one. Keep the issuer offline
  across crashes until reconciliation. Freeze the same tested image digest.
  A service must be recreated with the selected state mount and only the
  matching current key supplied by the secret manager. Do not restart
  a container with an old bind mount or inherited key.

## Command sequence and external maintenance lock

The compiled maintenance CLI accepts exactly six positional arguments.
The socket form targets only the generated sso_kek_inventory database.
The runner creates the required isolated roles and paths.

```text
node dist/scripts/kek-maintenance.js ACTION BUNDLE SOCKET_DIRECTORY VAULT ISSUER OPERATION_ID
```

For an authorized deployment, replace SOCKET_DIRECTORY with
`--connection-file` and set `DREAMSSO_DB_MODE=split` and
`DREAMSSO_KEK_MAINTENANCE_URL_FILE` to the absolute path of a read-only
0400/0600 regular file containing the dedicated maintenance PostgreSQL URL.
Never pass a URL or key value as a command argument. Use an isolated private
database network. The maintenance process also requires two read-only mounts:

- `/run/maintenance/update.lock` is the **same inode** the deployment
  supervisor locks shared throughout the update, from image selection to
  final health verification. The CLI acquires a nonblocking exclusive flock.
- `/run/maintenance/admission` is the trusted root-owned admission directory.
  The operator must publish its root-owned HOLD under exclusive exclusion,
  wait for earlier updaters to drain and hand off the lock to the CLI while
  keeping HOLD set. CLOSED, an absent or invalid HOLD, and a busy lease
  refuse the command. Keep HOLD across commands until independent acceptance.
  Only the original host coordinator can remove its own marker.

Automatic and attended schema jobs share the service's KEK advisory lock
and also serialize against changes to the registration drain. A blocked
job must exit before schema writes and container replacement. In enrolled
mode the candidate job gets only the migration login and read-only control
directory. It compares the current ticket and release tag with the SQL ledger
before assuming the schema owner. A drain, intent, missing control or
inconsistent release stops the job. Only the service and the separately
authorized maintenance process authenticate material with a KEK.

The issuer must match the independently pinned public identity. Use a clean
environment without application configuration or PostgreSQL variables.
Supply each operation's key outside the backup volume. Never pass a
deployment environment file. A normal runtime uses `DREAMSSO_KEK_CONTROL`
and the existing PQ path settings, plus its own current key.

| Action | Operation ID and effect |
|---|---|
| `enroll` | New ID for the existing trusted key. Explicitly records epoch 1 and checks the complete original store. Requires the DBA-provisioned empty table and no existing selection. |
| `verify` | Current ID. Validate the selected generation. A sealed generation must exactly match its cutover image. Use the read-only inventory for ordinary backup inspection. |
| `release` | Current ID. Revalidate with the target key, persist an independent approval, then commit the database release. This decision is irreversible. |
| `drain` | Next ID. Reject new registration commits while preserving existing valid retry responses. Drain in-flight writes and wait for live receipts to expire. |
| `cancel-drain` | Matching drain ID. Only for a released source without a pending intent. |
| `rotate` | Matching new ID after drain and external shutdown. Prepare an independent state tree and re-encrypt the current SQL data. Return sealed, without opening the service. |
| `recover` | Reuse the interrupted ID. Confirm or resume it from database and filesystem evidence. Never infer rollback from a failed command. |
| `abort` | Pending ID before SQL commit only. Verify the source, quarantine partial staging, and cancel the intent. An interrupted sealed rollback returns to sealed. |
| `rollback` | New ID with the trusted predecessor key. Only from an unapproved sealed generation. Rewrap into a higher epoch, then independently verify and release. |

After release, returning to an earlier trusted key is a new `drain` and
`rotate` over **today's** data with a new ID and a higher epoch. Never restore
an old database, undo a revocation or reset a queue to reverse a key change.
If compromise is suspected, do not reuse a former key. Initiate incident
recovery and evaluate all materials that may have been exposed.

## Recover a stopped operation

A nonzero exit or missing response does not identify the commit outcome.
Keep external isolation in place, retain both keys and run `recover` with
the original ID. The database row and intent determine what can be done.

| Observation | Safe behaviour |
|---|---|
| Source still selected, intent verified | A transaction without its durable epoch did not install new SQL ciphertext. Resume from the verified source or explicitly abort. |
| New SQL generation committed, intent present | Finish only the exact staged bytes matching the committed manifest. Recheck and sync directory changes even if a rename is already visible. |
| Sealed | SQL and files agree. The service is still denied. Verify, release or return to the trusted predecessor. |
| Approved | Release receipt is durable but SQL release has not been confirmed. Retry release. Do not roll back. |
| Open | The generation is released. Repeated recovery checks must not rewrite it. Ordinary state may have advanced since cutover. |
| Uncertain or conflicting evidence | Remain stopped. Preserve the operation, storage and logs for investigation. Never delete a marker to force startup. |

A sealed generation binds the original issuer, store ID, root, SQL and file
snapshots. The selected receipt also binds the non-secret operation and
numeric epoch. On release the SQL and state snapshots can evolve, so the
original cutover digests are not a freshness oracle for later backups.
Recovery of data and control together requires a separately trusted latest
record for epochs, revocations and trust floors. A coherent stale copy
cannot determine its own age.

## Constraints on further work

- Before any real maintenance, establish and verify a consistent recovery
  set including the matching database, complete files, policies, independent
  trust anchors, Redis safety state, configuration and separate key escrow.
  Verify the remaining lifetime of the mTLS certificate covers both the
  maintenance window and recovery buffer. Damaged or expired mandatory
  credentials require separate resolution.
- Keep `history-*` and `incomplete-*` private. The original encrypted
  provisioning key and receipt remain in the first history tree. New
  generations carry an authenticated archive record bound to the original
  evidence and the new epoch. The operation never reissues a root or
  overwrites the original receipt. Do not retire the old key until every
  required historical recovery set has been retired or independently migrated.
  Preserve any uncertain `.writing-*` objects for operator review.
- Staging loss after SQL commit is not repairable by blindly rerunning
  encryption. Newly randomized ciphertext would not match the committed
  ticket. Restore a reviewed consistent set only if no external effect or
  business write has occurred. Otherwise use separately reviewed forward
  recovery.
- The rehearsal does not validate production-sized tables, timers, host
  updater integration, hardware power-loss protection, external messages,
  or a live identity provider. A successful rehearsal does not authorize a deployment enrollment.
