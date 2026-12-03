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
| The browser client inserted many server values unescaped into `innerHTML` (DNS values, SQL results, deploy output, webhook commit messages, error text). Only the CSP prevented stored XSS. | ☑ Every interpolation goes through `esc()`. Buttons no longer use inline handlers at all (see follow-up F7). |
| Default admin password `changeme`. | ☑ Uses `ADMIN_PASSWORD`, or a random password printed once. |
| `.env.example` JWT secrets accepted in production. | ☑ Startup refuses short or placeholder secrets when `NODE_ENV=production`. |
| MySQL root password on the `mysqldump` command line (visible in `ps` and the shell audit log). | ☑ Passed via `MYSQL_PWD`. `--password=` removed from the shell whitelist. |
| Four test suites failed on a fresh checkout (`db/` directory missing). | ☑ `db.js` creates the directory (mode 0700). |

## Follow-ups — fixed in the second round

The residual risks left open by the first round, all now closed.

| # | Residual risk | Fix |
|---|---------------|-----|
| F1 | **Ghost apps ran as root under the shared PM2 daemon.** A Ghost (or npm install script) compromise was a root compromise. | ✅ Each tenant gets their **own PM2 daemon running as their Linux user** (`HOME` selects `~/.pm2`). Ghost files are `chown`ed to the tenant; `npm install`, `pm2 start` and `pm2 save` run with the tenant's uid/gid. Process actions, log tailing, deploy restarts and uninstall are routed to the owning daemon. Admins see every daemon; legacy root-daemon processes are still listed for their owner. |
| F2 | **No domain ownership verification.** | ✅ Non-admins must publish a DNS TXT record `_zpanel-challenge.<domain>` = `zpanel-verify=<random>` before a domain is created (`POST /api/domains` → `202` + claim; `POST /api/domains/claims/:id/verify`). Pending claims reserve nothing and expire after 7 days. The first successful verification discards everyone else's claims. Names under a domain you already own are exempt; names under **another** account's domain are always refused (even with verification off). Domain lookups are now case-insensitive. Tests: `domains/verify.test.js`. |
| F3 | **Deleting a user left their resources live.** | ✅ `DELETE /api/users/:id` deprovisions first and reports each step: PM2 apps and the tenant daemon, cron jobs and crontab, vhosts, DNS zones, FTP logins, mailboxes and aliases (Postfix and Dovecot maps rebuilt), MySQL logins, and the Linux account. Data is kept by default; `?purge=true` also deletes databases, maildirs, app and web files, backups and the home directory. An admin purge never deletes `VHOST_ROOT`. Self-deletion is refused. Tests: `users/deprovision.test.js`. |
| F4 | **File manager path checks were check-then-use** (symlink-swap race). | ✅ New `server/lib/safefs.js` emulates `openat`. It opens the parent directory, verifies the pinned fd with `/proc/self/fd`, then works on single names under it with `O_NOFOLLOW`. Uploads write to an `O_EXCL` temp file and then `rename`. Directory deletes first move the tree into a root-only `.zpanel-trash`. Tests include a real swap after pinning. On systems without `/proc` it falls back to check-then-use. |
| F5 | **Shell whitelist matched arguments individually, not by position.** `chmod 4777 /bin/bash` and `crontab /tmp/x` passed because each word matched some pattern. | ✅ Each command lists exact **call templates**: the same length, matched position by position. Value positions can't take flags or `..` segments; arguments must be strings. Commands no caller uses (`crontab`, `mysql`, `postfix`, `vsftpd`, …) were removed. Tests cover every real call shape and recombination attacks. |
| F6 | **Access tokens in `localStorage` and WebSocket URLs.** | ✅ The access token lives only in memory. After a reload the session comes back from the httpOnly `SameSite=Strict` refresh cookie, and refreshes are single-flight because refresh tokens rotate. WebSockets use a **single-use, 30-second, path-bound ticket** (`POST /api/auth/ws-ticket`); `?token=` is gone. |
| F7 | **Buttons dead under the CSP; downloads got 401.** | ☑ Every inline `onclick=` was replaced by `data-action` and `data-args` plus one delegated listener with an action allowlist; the CSP is unchanged. File and backup downloads use an authenticated `fetch` and a blob URL. Verified in Chromium: DNS, delete and confirm buttons, file download, live stats and session restore after reload. |

**Pre-existing bugs found and fixed along the way:**
- `ftp_accounts` had no `password` column, so creating an FTP account always failed. A migration adds it.
- The live-stats WebSocket never connected. Two path-bound `WebSocket.Server`s on one HTTP server abort each other's handshakes; upgrades are now routed by hand.
- After a successful refresh, boot parsed the stale `401` response.
- The Dovecot users path was hard-coded; it is now `DOVECOT_USERS_FILE`.

**Remaining limitations (by design / environment):**
- ⚠ Per-tenant PM2 daemons do not resurrect after a reboot unless `pm2 startup` is configured for each tenant user (or a systemd unit per tenant is added).
- ⚠ A tenant can't verify, inside the panel, a domain whose nameservers already point at this panel's DNS, because the TXT record would have to be created here first. An admin can add such domains directly.
- ⚠ `safefs` race protection needs Linux `/proc`.

## Breaking changes for operators

- Users can no longer pass arbitrary paths. `docRoot`, FTP `chrootDir`, app `installDir`, deploy `deployDir` and backup sources must be inside `VHOST_ROOT/<username>`. Existing domains, FTP accounts and apps are not re-validated, but **existing deploy hooks whose `deploy_dir` is outside the owner's tree will now fail at deploy time** and need to be moved.
- Deploy `build_cmd` is now `npm` or `composer` (legacy `npm install …` values are mapped). Other stored values fail at deploy time with a clear error.
- Non-admin deploys and cron jobs require a provisioned system user (`POST /api/isolation/provision`).
- The SQL query runner needs the database user's password.
- `PUT /api/isolation/quota` is admin-only and takes `{ userId, quotaMb }`.
- `POST /api/cron` ignores `systemUser` for non-admins.
- **Second round:**
  - Non-admins adding a domain get `202` and a TXT challenge instead of `201`. Set `DOMAIN_VERIFICATION=off` to restore the old behaviour.
  - WebSocket clients must fetch a ticket from `POST /api/auth/ws-ticket` and connect with `?ticket=`. `?token=` is no longer accepted.
  - `DELETE /api/users/:id` now revokes everything on the host; add `?purge=true` to also delete data.
  - Ghost installs for non-admins need a provisioned system user. Existing Ghost apps keep running in root's daemon until they are reinstalled.
  - Only the exact shell call shapes the panel itself makes are accepted.
