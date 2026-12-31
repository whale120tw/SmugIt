# SmugIt

- **Detect & Exploit Request Smuggling Easier!**
- *With more exploits and techniques*
- [@whale120tw](https://github.com/whale120tw)

SmugIt is a CLI tool for finding **HTTP desync** and, where it can be proven,
**HTTP request‑smuggling vulnerabilities** — and these are **not the same
thing** 😉:

- **HTTP Desync (`DESN`)** — the front‑end and back‑end *disagree on where one
  request ends*. SmugIt confirms this positively (the next request on the socket
  receives a smuggled request's response).
- **HTTP Request Smuggling Vulnerability (`VULN`)** — a desync with a *proven
  impact*: a WAF bypass, admin access, a captured request, a reflected payload…
  SmugIt only calls it `VULN` once it actually demonstrates that (a `--match`
  hit, or an exploit mode like `--coerce` succeeding).

A desync is a prerequisite, not automatically an exploitable vulnerability.
SmugIt reports the two separately so you don't over‑claim.

*Why another one?* The existing automated request‑smuggling tools each come with
their own environment headaches and/or support too few techniques — so I built
my own.

> ⚠️ **Development stage — unstable.** Verdicts can be flaky (especially HTTP/2),
> framing/heuristics are still being calibrated, and output may change. Treat
> results as leads to verify by hand, not as proof. **Authorized testing only**
> (your own labs, CTFs, bug‑bounty scope, engagements).

---

## Installation

One line, from the repo root:

```bash
pip3 install -e .
```

On Debian/Ubuntu you'll likely hit PEP 668 (“externally‑managed‑environment”).
Pick one:

```bash
# A) a virtualenv (recommended)
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# B) user install, override the PEP 668 guard
pip3 install -e . --break-system-packages

# C) pipx (isolated)
pipx install -e .
```

Requires **Python ≥ 3.10**. This installs the `smugit` command (and
`python3 -m smugit`) so it works from **any directory**. Verify:

```bash
smugit --version
```

---

## Supported attacks

✅ = detection is relatively **stable / well‑calibrated**  ·
⚠️ = **unstable / best‑effort** — verify by hand.

| Attack | Mode | Status |
|---|---|:--:|
| CL.TE / TE.CL desync (+ 24 TE obfuscations for WAF/parser bypass) | `test`, `smug` | ✅ |
| CL.CL (duplicate Content‑Length) | `test`, `smug` | ⚠️ |
| CL.0 / 0.CL | `test`, `smug`, `--cl0-scan` | ⚠️ |
| HTTP/2 → HTTP/1 downgrade: H2.CL / H2.TE / H2.CRLF (+ H2 obfuscations) | `test`, `smug -T H2.*` | ⚠️ |
| HTTP/2 request tunnelling | `test` | ⚠️ |
| Connection‑state / first‑request routing | `test`, `--conn-state` | ⚠️ |
| CVE attribution + active PoCs (Apache / gunicorn / varnish / …) | `test --level 3`, `smug` | ⚠️ |
| **Exploit:** force‑admin / victim coercion | `smug --coerce` | ✅ |
| **Exploit:** reflected‑XSS / header injection delivery | `smug --inject-header/--inject-content` | ✅ |
| **Exploit:** request capture (steal another user's request) | `smug --listen` | ⚠️ |
| **Exploit:** reveal front‑end‑injected headers | `smug --reveal-rewrite` | ⚠️ |

Notes:

- Besides **`DESN`**, pay attention to **`SUSP`** too — it's *suggestive, not
  proof* (e.g. a stalled/oddly‑handled follow‑up), and on a real target it's
  often a desync worth confirming by hand.
- **Recommended for most targets: `--level 3 --workers 1`, and specify an output
  file with `-o`.** Level 3 runs the full matrix (obfuscation sweep +
  CL.CL/CL.0/0.CL + H2 + CVE); **`--workers 1` is important** — concurrent probes
  poison each other's connection state and cause false negatives (it is the
  default, but be explicit). It is recommended to use `--level 3` and to specify
  an output file with `-o` so the complete raw conversation is saved for
  after‑the‑fact review.

---

## Usage

```
smugit test -t <url> [-x <smuggled>] [options]    # detection matrix (DESN/VULN/SUSP)
smugit smug -t <url> -x <smuggled>  [options]     # fire one technique, show the RAW response
smugit smug --list-techniques                     # list classes (-T) and obfuscations (--te)
```

`-t` = the request you send (front‑end target). `-x` = the request you want to
smuggle (path **and** Host come from this, e.g. `-x http://localhost/admin`).
`-x` is **required for `smug`**, but **optional for `test`** — omit it and `test`
probes a random path (a quick "is anything desyncing here?" smoke test).

Common options:

| Flag | Meaning |
|---|---|
| `--level {1,2,3}` | `test` depth (1 = plain, 2 = obfuscation sweep, 3 = + CL.CL/CL.0/0.CL/H2/CVE) |
| `--workers N` | concurrent probes (**default 1; keep it 1 for smuggling**) |
| `-T, --technique` | pin a class: `CL.TE`, `TE.CL`, `H2.CL`, … (default `AUTO` — also runs H2+CVE) |
| `--te KEY` | pin one obfuscation (`nospace`, `xprefix`, `leading_tab`, …; substring ok) |
| `--match REGEX` | success/loot pattern to hunt in the response (nothing is hard‑coded). A hit ⇒ `VULN` |
| `--only CLASSES` | (`test`) restrict to classes, e.g. `--only TE.CL,H2.CL` |
| `--coerce` | force a victim (admin bot) to issue the smuggled request |
| `--listen [--listen-time S]` | capture another user's request over a window |
| `--inject-header 'N: V'` / `--inject-content DATA` | carry an XSS/SSRF/header payload in the smuggle |
| `--no-h2` / `--no-cve` | skip the H2 / CVE parts (test, and smug AUTO) |
| `-o FILE` | stream the raw conversation to a file (`-o -` = stdout; no `-o` ⇒ a `/tmp` log) |
| `-v` | verbose (full conversation + evidence) |

### Examples

```bash
# Detect everything on a lab, serialized (recommended)
smugit test -t https://LAB.web-security-academy.net/ -x /admin --level 3 --workers 1 -v

# Exploit a TE.CL WAF bypass and grab the flag (smuggle /admin with Host: localhost)
smugit smug -t https://LAB/ -x http://localhost/admin -T TE.CL --te plain \
       --match 'HTB\{[0-9a-f]+\}'

# Force the admin bot to trigger a privileged action
smugit smug -t http://LAB/ -x '/admin?reveal_flag=1' --coerce --listen-time 60

# Capture another user's in‑flight request
smugit smug -t https://LAB/ --listen --listen-time 60

# Pin an HTTP/2 downgrade and show the raw response
smugit smug -t https://LAB/ -x /admin -T H2.CL
```

---

## TODO

- [ ] Stabilize H2 Attacks
- [ ] Implement Parameter CRLF Injection Test
- [ ] More CVEs
