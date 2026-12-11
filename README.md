# CTF Quick Wins

A collection of concise, evidence-based write-ups from hands-on cybersecurity labs and CTF exercises.

These notes document the approach, important observations, attack paths, and defensive lessons learned. They are intended for education and portfolio review.

## Write-ups

| Challenge | Topics covered | Write-up |
|---|---|---|
| **TryHackMe — ValenFind** | Path traversal, arbitrary file read, source-code review, exposed administrative token, SQLite database export, privilege-boundary observations | [Read the write-up](writeups/tryhackme-valenfind.md) |
| **TryHackMe — Injectics** | Information disclosure, authentication SQL injection, stacked queries, database recovery behavior, SSTI, Twig, RCE | [Read the write-up](writeups/tryhackme-injectics.md) |
| **Hack The Box — Unified** | Log4Shell (CVE-2021-44228), JNDI/LDAP callback validation, Tomcat `BeanFactory` gadget, unauthenticated MongoDB, hash overwrite instead of cracking, plaintext credentials, credential reuse, trust boundaries, credential lifecycle, defense in depth | [Read the write-up](writeups/htb-unified.md) |

Short-form entries for boxes solved without a full write-up are in the [CTF log](CTF-Log.md): TryHackMe Support (six weak points chained from username guessing to command injection and RCE) and Hack The Box Unified.

## Skills demonstrated

- Web application reconnaissance and endpoint analysis
- Identifying and validating common web vulnerabilities
- Reviewing application source and exposed configuration
- Understanding SQL injection and server-side template injection
- Documenting evidence, impact, limitations, and remediation
- Distinguishing confirmed findings from assumptions

## How to use this repository

1. Start with the executive summary in each write-up.
2. Follow the documented assessment steps and observations.
3. Review the findings and remediation sections to understand the defensive perspective.
4. Treat challenge flags and payloads as spoilers; use the write-ups after attempting the labs yourself.

## Responsible use

All techniques documented here are drawn from authorized training environments. Some examples are intentionally destructive within their isolated challenge context. Never test them against systems you do not own or lack explicit permission to assess.

## Author

**Mazen Taha** — Artificial Intelligence student learning cybersecurity through practical labs and independent projects.

- [GitHub profile](https://github.com/Mazen-black)
- [LinkedIn](https://www.linkedin.com/in/mazen-taha-5a4608338/)
