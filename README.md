# HTB Writeups

Walkthroughs and notes from my work on [Hack The Box](https://www.hackthebox.com/) — machines, challenges, and Academy modules. These document how I approach a target: enumeration, the reasoning behind each step, the dead ends, and the reusable takeaways.

> 🔗 **My HTB profile:** https://profile.hackthebox.com/profile/019d98f7-df29-7381-a60c-4159ff40b319

> _Cybersecurity professional with dual degrees in Cybersecurity and Software Engineering. I use Hack The Box to sharpen my offensive security skills — these writeups document the methodology behind each solve, not just the flag. Open to opportunities in offensive/application security._

## Index

### Academy
| Module / Assessment | Topic | Writeup |
|---|---|---|
| SSRF — Final Assessment | SSRF -> SSTI -> RCE (Twig) | [TruckAPI](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/ssrf-final.md) |
| File Upload Attacks — Skills Assessment | Upload filter bypass -> XXE -> RCE | [File Upload Chain](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/file-upload.md) |
| Command Injections — Skills Assessment | Filter-bypass OS command injection | [Command Injection](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/command-injection.md) |
| Cross-Site Scripting (XSS) — Skills Assessment | Blind XSS -> admin cookie theft | [Blind XSS](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/xss-skills.md) |
| Login Brute Forcing — Skills Assessment | Basic-auth -> SSH -> pivot -> FTP (Hydra) | [Brute Force Chain](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/brute-force.md) |
| Broken Authentication — Skills Assessment | User enum -> password brute force -> 2FA bypass | [Broken Auth](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/broken-authentication.md) |
| Web Attacks — Skills Assessment | IDOR -> verb tampering -> XXE (full chain) | [Web Attacks Chain](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/web-attacks.md) |
| File Inclusion — Skills Assessment | LFI filter bypass -> upload -> include() RCE | [File Inclusion Chain](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/file-inclusion.md) |
| GraphQL — Skills Assessment | API-key leak -> gated query -> UNION SQLi | [GraphQL Chain](https://github.com/jdbrinck/HTB-Writeups/blob/main/htb-writeups/academy/graphql_attacks.md) |

### Machines
| Box | Difficulty | OS | Writeup |
|---|---|---|---|
| _(retired boxes go here)_ | | | |

### Challenges
| Challenge | Category | Writeup |
|---|---|---|
| _(challenge writeups go here)_ | | |

## Skills demonstrated
- **Web** — SSRF, SSTI, template-engine RCE, file-upload bypass, XXE, command injection, XSS (blind / session hijacking), HTTP verb tampering, IDOR, LFI / directory traversal, GraphQL (introspection / SQLi), access-control chaining
- **Access** — credential brute forcing (Hydra/ffuf), username enumeration, SSH/FTP, loopback pivoting, 2FA bypass, predictable-token account takeover
- _(add as you go: AD, privesc, reversing, crypto, ...)_

## Scope
> [!IMPORTANT]
> Only **retired** machines, challenges, and Academy content are published here — never active machines, in line with HTB's rules. The focus is method, not spoilers.
