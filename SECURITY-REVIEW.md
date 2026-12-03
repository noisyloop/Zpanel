# Zpanel security review — December 2026

Scope: the whole repository at `c8f9211` (server, shell runner, all modules, browser client).
Method: full manual code read, then a local proof of concept for each finding
using two ordinary (non-admin) accounts, `alice` and `mallory`. The panel runs as
root (it writes nginx configs and creates Linux users), so any gap that reaches the
filesystem or a command reaches root.

**Root cause.** Every route checks *that* you are logged in, but most did not check
that a path, record or process *belongs to you*. Path checks only confirmed "somewhere
under `/var/www`", not "inside this tenant's own folder", and symlinks were followed.

Status legend: ✅ fixed and covered by a regression test in `server/security.test.js`,
☑ fixed (verified end to end against a running server), ⚠ residual risk / follow-up.

## Critical — any logged-in user could take over the server

| # | Finding | Where | Fix |
|---|---------|-------|-----|
| C1 | Deploy hook `build_cmd` could run **any** whitelisted binary as root with free arguments (`chmod 4777 /bin/bash`, `crontab /tmp/x`, `userdel -r …`, `npm install` running attacker install scripts). `deploy_dir` could be anywhere, so a planted `.git/config` (`core.fsmonitor`) ran during `git pull` as root. | `deploy/index.js` | ✅ Only two build presets (`npm`, `composer`) with server-fixed arguments. `deploy_dir` must be inside `VHOST_ROOT/<username>` (symlinks resolved, re-checked at deploy time). git and the build step run **as the owner's own Linux user** (`spawn` uid/gid). Non-admins must have a provisioned system user before deploys run. `pm2_name` must be one of the owner's processes. |
| C2 | Cron jobs could target **any** Linux account except the literal `root` (other tenants, `www-data`, `mysql`). `GET /api/cron/raw` read any crontab. `%` in commands injects crontab stdin. | `cron/routes.js` | ✅ The target account is resolved on the server from `system_users`. Users get only their own account; admins only provisioned accounts. `%` is rejected and schedules are normalised. |
| C3 | File manager was not scoped per tenant and followed symlinks. Any user could read, write and delete every tenant's files; a symlink (planted via the zip installer, git or cron) allowed reading `/etc/shadow` or uploading into `/etc/cron.d`. | `files/index.js` | ✅ Each user is confined to `FILE_ROOT/<username>` (admins: `FILE_ROOT`). Every path is checked after `realpath`. Listing uses `lstat`. Deleting a symlink removes the link, not its target. Uploads never write through a symlink. |
| C4 | The SQL query runner connected as **MySQL root**: `SELECT * FROM mysql.user`, other tenants' schemas, `LOAD_FILE`, `INTO OUTFILE`. | `databases/index.js` | ✅ Queries run on a connection authenticated as the database's **own** MySQL user, in a read-only transaction. The UI asks for that password. MySQL's own grants enforce isolation. |
| C5 | Database creation used `IF NOT EXISTS` and only checked the panel's table. Naming a database `mysql` granted ALL on the grant tables; using `root` or another tenant's DB user, then deleting, **dropped that MySQL account**. | `databases/index.js` | ✅ Reserved names are refused, panel-side uniqueness is checked for both name and user, and plain `CREATE DATABASE` / `CREATE USER` fail if the object already exists (with rollback). |
| C6 | WordPress installer wrote `dbPassword` and `siteUrl` unescaped into `wp-config.php` → PHP code execution. | `apps/index.js` | ✅ PHP single-quoted string escaping. `siteUrl` must be a plain http(s) URL. |
| C7 | `docRoot` accepted newlines and was written into nginx config, allowing `location /leak { alias /; }` injection. It could also point at other tenants' folders. | `domains/vhost.js` | ✅ Paths written to any config are limited to `[A-Za-z0-9/_.@+-]`, must be inside `VHOST_ROOT/<username>` and cannot be the root itself. `buildVhostConfig` re-validates its own inputs. |

## High

| # | Finding | Fix |
|---|---------|-----|
| H8 | **Unauthenticated crash.** `POST /api/deploy/webhook/:id` with any `x-hub-signature-256` killed the process: the global JSON parser handed an object to `createHmac`, and `timingSafeEqual` throws on length mismatch, inside an async Express 4 handler (unhandled rejection → exit). Side effect: JSON GitHub webhooks could never have worked. | ✅ Raw body captured before `express.json()`. Verification never throws (length check, try/catch). The route is synchronous with try/catch. Unknown hook ids and bad signatures give the same 401. Webhook fields are bounded strings. Added a global error handler and an `unhandledRejection` safety net. ☑ Valid GitHub JSON webhooks now return `queued`. |
| H9 | DNS record IDOR: `PUT/DELETE /api/domains/:mine/dns/:recordId` never checked the record belonged to `:mine`, so any tenant could rewrite any DNS record. | ✅ Every update/delete matches `id AND domain_id`. |
| H10 | Zone-file injection via TXT/SRV values, TTL and priority (newlines, quotes, `$INCLUDE /etc/shadow`). | ✅ Strict per-type validators. TTL and priority must be bounded integers. Records are re-validated when the zone is written. Zone file names are validated. |
| H11 | Email alias *source* was not tied to the caller's domain, so `ceo@victim.com` could be forwarded to the attacker. Local parts like `..` resolved to the domain's maildir root, and mailbox quota was unvalidated (passwd-file line injection). | ✅ Alias source must be on the caller's domain. Dot-segment local parts are rejected. Quota must be an integer. DKIM selector is validated. `/api/email/config/:id` now checks ownership. |
| H12 | Backup allowlist trusted `domains.doc_root`, which the user sets. A domain with `docRoot: /var/www` unlocked backup and restore of every tenant. This bypassed the previous fix. | ✅ The allowlist comes only from server-side facts (`VHOST_ROOT/<username>`, provisioned home dir), checked after `realpath`. Restores run as the tenant's Linux user when one exists. |
| H13 | FTP chroot, app install dir and static-site `archivePath` accepted any folder under `/var/www` (or any file on disk). Installing at `/var/www` then uninstalling ran `rm -rf /var/www`. Zips kept symlinks. | ✅ All are scoped to the tenant tree and can't equal it. `archivePath` must be inside the caller's files. Symlinks are stripped after every extraction. Uninstall re-validates before deleting. `domainId` ownership is checked. |
| H14 | Any user could list, stop, restart, delete and tail logs of **every** PM2 process. | ✅ Ownership comes from `installed_apps.pm2_name`. Lists are filtered, actions and the `/ws/logs` socket are restricted to the owner or an admin, and `pm2 save` is admin-only. Ghost `pm2Name` must be unused. |

## Medium / Low

| Finding | Fix |
|---------|-----|
| Users could raise their own disk quota. | ✅ Quota changes are admin-only. Provisioning uses the default for non-admins. |
| The role in the JWT was trusted for its whole lifetime; deleted or demoted users kept access for up to 15 minutes. | ✅ Every request (and both WebSockets) re-loads the user. JWT algorithm is pinned to HS256. Role changes revoke refresh tokens. |
| **Deleting any user who had ever logged in failed** (`FOREIGN KEY constraint failed` on `audit_log`), so accounts could never be revoked. | ✅ Audit rows are detached (the username is kept) inside a transaction before the delete. |
| Changing your own password didn't need the current one (the client faked it with an extra login) and left other sessions alive. | ✅ The server verifies `currentPassword`, revokes all refresh tokens, re-issues one for the current session, and rate-limits the endpoint. |
| A TOTP code could be replayed within its validity window. | ✅ The last accepted time-step is stored and only newer steps are accepted. Comparison is constant-time. TOTP management endpoints are rate-limited. |
| The browser client inserted many server values unescaped into `innerHTML` (DNS values, SQL results, deploy output, webhook commit messages, error text). Only the CSP prevented stored XSS. | ☑ Every interpolation goes through `esc()`. Inline-handler string arguments use `jsArg()` (JSON + HTML escaping). |
| Default admin password `changeme`. | ☑ Uses `ADMIN_PASSWORD`, or a random password printed once. |
| `.env.example` JWT secrets accepted in production. | ☑ Startup refuses short or placeholder secrets when `NODE_ENV=production`. |
| MySQL root password on the `mysqldump` command line (visible in `ps` and the shell audit log). | ☑ Passed via `MYSQL_PWD`. `--password=` removed from the shell whitelist. |
| Four test suites failed on a fresh checkout (`db/` directory missing). | ☑ `db.js` creates the directory (mode 0700). |

## Residual risks / follow-ups (not fixed here)

- ⚠ **Ghost apps run as root under the shared PM2 daemon.** Fixing this needs a per-user PM2 daemon (or systemd user units) — a bigger change.
- ⚠ **No domain ownership verification.** Any user can claim any not-yet-claimed domain name (and issue a certificate for it). Add a DNS TXT or HTTP challenge before activation.
- ⚠ **Deleting a user doesn't clean up system resources** (vhosts, crontab, MySQL accounts, Linux user, FTP account). Add a deprovisioning step.
- ⚠ **Path checks are check-then-use.** A tenant who can write to their own tree concurrently could race a symlink swap. Running file operations as the tenant's uid (like deploys now do), or using `openat`/`O_NOFOLLOW`, would close it.
- ⚠ The shell whitelist validates each argument against a per-command set, not by position. It is no longer reachable with user-chosen commands, but per-call argument templates would be sturdier.
- ⚠ Access tokens are still in `localStorage` and passed in WebSocket URLs (which can end up in proxy logs).
- ⚠ **Functional, pre-existing:** the CSP (correctly) blocks inline `onclick=` attributes, so many table buttons (Delete, DNS, Renew, …) do nothing. Move them to `addEventListener`. **Do not add `'unsafe-inline'` to `script-src`.** The file-download link also navigates without the `Authorization` header, so it gets a 401.

## Breaking changes for operators

- Users can no longer pass arbitrary paths. `docRoot`, FTP `chrootDir`, app `installDir`, deploy `deployDir` and backup sources must be inside `VHOST_ROOT/<username>`. Existing domains, FTP accounts and apps are not re-validated, but **existing deploy hooks whose `deploy_dir` is outside the owner's tree will now fail at deploy time** and need to be moved.
- Deploy `build_cmd` is now `npm` or `composer` (legacy `npm install …` values are mapped). Other stored values fail at deploy time with a clear error.
- Non-admin deploys and cron jobs require a provisioned system user (`POST /api/isolation/provision`).
- The SQL query runner needs the database user's password.
- `PUT /api/isolation/quota` is admin-only and takes `{ userId, quotaMb }`.
- `POST /api/cron` ignores `systemUser` for non-admins.
