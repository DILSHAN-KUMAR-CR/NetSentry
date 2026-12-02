# Workspace ownership and migration

Revision c82d39ba2104 follows e31716022c61. Every user present at migration receives their original role in Legacy lab (ID 1). Historical investigation and audit rows keep their IDs and contents. Later public registrations start with no memberships. Creating a workspace grants its creator administrator rights in that workspace. Administrators can add existing accounts through Administration. The membership role controls investigation or management rights independently of an account's original role.

Captures and incidents own workspace IDs. Packet samples, flows, devices and alerts inherit ownership through the capture. Analyst actions inherit the alert's scope. Incident links validate both referenced objects in the same authorized workspace. Retention settings, reputation cache, cooldowns, rule thresholds, member lists and investigation audit events are scoped. The worker reads the queued capture's workspace before loading thresholds and writing audit events. Each workspace deduplicates capture hashes independently. Newly generated account authentication events remain global and do not appear in workspace audit views. Historical audits were assigned to Legacy lab. Login throttling, credentials, sessions, parser limits and service health remain deployment-wide. The original Windows host counters belong to Legacy lab.

## Apply to an existing SQLite installation

1. Stop the API and worker and keep the deployment offline until validation finishes. Preserve the current source including uncommitted files, the built console, configuration and pending spool. Protect backups with the same access restrictions as the database.
2. Use SQLite's backup API to make a consistent private snapshot of the existing database. Verify its integrity and foreign keys. Copy the snapshot to a second file for rehearsal.
3. From the updated project root set PYTHONPATH to backend and point DATABASE_URL at the absolute SQLite rehearsal file. Run python -m alembic upgrade head followed by python scripts/verify_workspace_migration.py BEFORE_DB REHEARSAL_DB. The verifier compares original column values, relationships, memberships and rules without displaying them.
4. After rehearsal, remove the rehearsal override, confirm the intended database and run the same migration and comparison on the offline installation. Use python -m alembic current and python -m alembic check. Start the API and worker with the same database configuration.
5. Retention CLI defaults to workspace 1 for compatibility. Supply --workspace ID to preview another workspace. Local create-user also accepts --workspace ID. Public registration never uses this operator bootstrap.

## Rollback

Before reopening the service, restore the validated Phase 1 snapshot into a fresh file using SQLite's backup API. Point the previous application at this restored file and its original spool. Restore the saved prior source and frontend build together. Keep the failed database for investigation and keep its WAL files with it. A backup restore after new writes loses those writes unless they are separately recovered. An automatic downgrade cannot preserve independent workspaces and duplicate digests in the original schema. PostgreSQL deployments should rehearse a private pg_dump/restore and migration before rollout.
