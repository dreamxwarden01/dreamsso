# PostgreSQL roles and schema releases

The configured SSO checks its schema in a read-only transaction before serving
traffic. It will not create or upgrade a schema at boot. This applies to a
held PQ installation too. The Account service has no SSO database login.

## Identities

Use a dedicated PostgreSQL 17+ primary and the public schema. Keep the database,
extensions and role marker under an independent administrator. Test that login
from a separate session before changing any application wiring.

| Identity | Use |
|---|---|
| Existing DBA | Provisions roles and extensions, owns the profile, retains the recovery path. Keep this credential out of the application and migration job. |
| `dreamsso_owner` | Non-login owner of the application objects and migration ledger. |
| `dreamsso_migrator` | Non-inheriting login. Uses `SET LOCAL ROLE dreamsso_owner` only in the dedicated deployment transaction. |
| `dreamsso_runtime` | Non-inheriting login with [explicit business grants](../db/ops/runtime-grants.sql), sequence usage and read-only deployment metadata. |

The role profile is independent of signing and encryption keys. The separate
[KEK enrollment and maintenance procedure](KEK_MAINTENANCE.md) is an explicit
DBA operation. Installing the compatible application does not enroll a
database. A normal deployment must never execute bootstrap-kek.sql.

## Provision or adopt

1. Verify a recoverable backup of the current data, cluster roles, configuration,
   identity material and matching deployment. Keep secret escrow separate.
   Stop all application writers and release jobs. Retain the old image and its
   original connection settings until adoption and recovery are verified.
2. For new installations, create an empty database and install `citext` and
   `pgcrypto` in public as the DBA. Existing installations must have their
   complete migration history. Review the historical scripts against the
   previously deployed version before accepting their initial checksums.
3. Connect directly to the intended database as DBA. From the repository
   root, supply the expected database name separately. The script checks
   the target, extensions, live sessions, locks and role graph. It does not
   reset passwords or transfer all objects owned by the administrator.

   ```sh
   psql -X -v ON_ERROR_STOP=1 -v target_database="$PGDATABASE" -f db/ops/bootstrap-roles.sql
   ```

4. Assign distinct random credentials through a protected channel. The service
   receives only its runtime `DATABASE_URL` and `DREAMSSO_DB_MODE=split`.
   Its normal SSO settings are still required. Keep all database bootstrap
   variables and migration credentials outside the service.
5. Run the **same immutable candidate image** in a disposable job with the
   command below. Use `--bootstrap` only for the empty database. Use
   `--maintenance` for initial adoption of an existing database or a reviewed
   offline migration. Do not start the server, publish ports or attach the
   signing store, Redis credentials or the normal service environment.

   ```text
   node dist/scripts/migrate.js --maintenance
   ```

   Set `DREAMSSO_DB_MODE=split` and `DREAMSSO_MIGRATION_URL_FILE` in the
   job. Mount a single regular file read-only at that absolute path, owned
   by the job UID, mode 0400 or 0600, containing only the migrator PostgreSQL
   URL with a database name, no query or fragment and an optional trailing
   newline. Keep the value out of logs and command lines. Use the private
   data network and an unprivileged, read-only container.
6. Check schema, ownership, login flow, permissions and health with the runtime
   identity. Recreate only the intended service with the validated image.
   Verify the actual image, database role and existing mounts before resuming
   normal updates. The old single-role image may require original connection
   settings during a controlled fallback.

## Profile synchronization

Migration 013 adds a managed profile revision and the per-application login
history table. It requires an attended migration after upgrading the receiving
applications. The optional [prior login import](PROFILE_SYNC.md#optional-one-time-import)
uses the runtime identity in a separate, held maintenance job. Never attach
its inputs or runtime environment to the schema migration job.

## Automatic releases

CI tests both upgrade and fresh provisioning in isolated clusters before
publishing the application image. A deployment host serializes updates and
validates the candidate digest and `org.dreamsso.database=split-v1` label.
Require the candidate label `org.dreamsso.kek-guard=1`. An enrolled
installation needs a matching read-only `DREAMSSO_KEK_CONTROL` mount for
both the runtime and the job, never a KEK or signing store in the job.
Hold the host's shared deployment lock through the final health check.
While the previous service is healthy, run the isolated candidate's
`node dist/scripts/migrate.js --auto`. Wait for a successful exit and a
ready report, revalidate the image and deployment model, then replace the
service with that exact candidate. Check health and identity again. Skip
the job if the correct image is already running with the expected profile.

- Add numbered SQL files in `db/migrations/`, update `db/schema.sql`, and
  explicitly grant any new application privileges in `db/ops/runtime-grants.sql`.
  Preserve previously recorded files unchanged. Missing or modified history
  stops the job. A configured older runtime requires its own known revisions
  and can coexist with compatible additional revisions.
- Online changes require a first line of `-- dreamsso: online`. Only use
  this declaration after reviewing compatibility with the **running** service.
  It is a human assertion, not a SQL compatibility analyser. Keep the whole
  batch transactional. Avoid explicit transaction control, nontransactional
  commands and external side effects. Add before removing, backfill separately
  and defer incompatible steps to an attended maintenance window.
- Unclassified pending files halt automatic deployment. A failed batch rolls
  back its DDL, history and grants together. PostgreSQL sequence advancement
  is not transactional. Keep auth high-water marks monotonic. Never use the
  migration job to reset them.
- Concurrent jobs serialize under the migration lock. On connection loss
  inspect the committed ledger before retrying the same candidate. Leave the
  existing service running on migration failure. If the candidate fails after
  replacement, investigate the health failure before rollback. Never restore
  stale business data to roll back an image.

For a legacy database with no role profile, apply pre-start upgrades explicitly
with `npm run migrate` from a source checkout using the legacy deployment
environment. Only the original unconfigured, token-gated installer can still
initialize an empty legacy database. Neither path adopts a split database.

Run `npm run test:database-roles` with a local Docker engine. Set
`DREAMSSO_TEST_DOCKER_CONTEXT=default` when using the default local context.
The test uses synthetic data and ephemeral loopback ports.
