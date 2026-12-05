# CTF Log — Quick Wins

Short-form entries for boxes solved without a full write-up. Each one documents the exploitation chain and key technique, not every step.

---

## TryHackMe — Support (Web Application Vulnerabilities II — final box)

**Goal:** Pentest the Support Ops platform → achieve RCE
**Chain:** Username Guessing → Brute Force → Cookie/Role Tampering → Path Traversal → IDOR → Command Injection → RCE

### Summary

Started with full enumeration (`gobuster`, source code review) — standard wordlists didn't surface the admin path directly, but `gobuster` did flag a `config` file that returned no direct access.

Guessed the support account's username (`help@support.thm`) from the page branding, then used **Hydra** to brute-force the password successfully.

After logging in, found an `admin=false` flag in the session **cookie** (MD5-hashed). Flipped it to `true` via DevTools and refreshed — privilege escalated to an "IT" role.

The `config` file `gobuster` had found earlier wasn't directly reachable, but a **path traversal** (`../config`) got around that restriction and leaked the **admin password** — without a matching username.

Found the missing username via **parameter manipulation** on `/api.php?id=`: dropping the ID value returned the full user list instead of a single record, revealing the admin account.

Logged in as admin → **Flag 1 captured.**

Spotted a `sys` parameter in a request further down the application. Recognized it as a likely **Command Injection** point and used `;` as a command separator (confirmed the technique via a public write-up after an initial failed attempt) to run:
```
cat /ubuntu/user.flag
```
→ **RCE confirmed, final flag captured.**

### Key takeaway

No single vulnerability here was severe on its own — the real risk was **chaining** six separate weak points (recon leak → weak credentials → client-side trust → path traversal → IDOR → injection) into full remote code execution. Same lesson as Recruit: a proper review has to look at how findings combine, not just rate each one in isolation.

---

## Hack The Box — Unified (Log4Shell → credential reuse)

**Goal:** Foothold on a UniFi Network controller → root
**Chain:** Version disclosure → Log4Shell (CVE-2021-44228) → RCE as `unifi` → unauthenticated MongoDB on loopback → hash overwrite → controller admin → plaintext SSH credentials → root

### Summary

The controller leaked its version through an unauthenticated `/status` endpoint (`6.4.54`), which ships a vulnerable Log4j. The login endpoint logs the `remember` field before validating it, so a `${jndi:ldap://...}` payload there produced an outbound lookup — confirmed with `tcpdump` before any exploitation. RogueJNDI's `o=tomcat` payload gave a shell as the `unifi` service account.

From there, `mongod` was listening on `127.0.0.1:27117` without authentication. Rather than cracking the administrator's SHA-512 crypt hash, the hash was overwritten with a known value. Logging into the controller exposed the `mgmt` settings, which store the device SSH credentials in plaintext — and those credentials were reused for the host's `root` account.

Full write-up: [writeups/htb-unified.md](writeups/htb-unified.md)

### Key takeaway

Not a single hash was cracked. Every step came from **read or write access to application data**: the database was writable, the settings were readable, and the credentials were reused. Also a reminder that `Runtime.exec(String)` is not a shell — payloads with `>`, `|`, or quotes silently fail without the base64 + brace-expansion trick.
