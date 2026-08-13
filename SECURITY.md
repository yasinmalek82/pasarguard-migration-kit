# Security policy

## Credentials

- Never pass a PasarGuard API key on the command line.
- Let the tools request it with a hidden prompt, or use `PASARGUARD_API_KEY` only in a protected root session.
- Revoke temporary API keys immediately after migration.
- Journal files, manager state and Nginx maps are operationally sensitive and are written with mode `0600`.
- Never commit databases, journals, manager state, activity maps, certificates, API keys or generated gateway maps.

## Safe operating model

- The source SQLite database is opened with `mode=ro` and `PRAGMA query_only=ON`.
- Writes require `--apply` or `--final-sync` plus the exact dry-run `PLAN_ID`.
- Bulk writes require a fresh READY preflight report whose source identity, panel, policy and backup are revalidated.
- `limit_ip` is never silently discarded or guessed: the operator must block, map it to `hwid_limit`, or explicitly ignore it.
- Newly created users are rolled back when verification fails.
- TLS certificate verification cannot be disabled by a command-line flag.
- Gateway access logs are disabled by default. The opt-in activity format excludes IPs, tokens, URIs and User-Agents and stores only time, an opaque fingerprint, status and response size.

## Reporting vulnerabilities

Do not open a public issue containing a live subscription URL, UUID, database or API key. Use GitHub private vulnerability reporting when it is available for the repository.
