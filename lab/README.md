# smugit lab

Docker targets for exercising and calibrating smugit. **Local only** — do not
expose these ports off your machine; several are intentionally vulnerable.

## Targets

| host port | target | what it's for |
|-----------|--------|---------------|
| 8201 | gunicorn 20.0.4 (direct) | CVE-2024-1135 (conflicting TE), Sec-WebSocket-Key1 8-byte body |
| 8211 | nginx → gunicorn 20.0.4 | classic front(CL)/back desync (CL.TE family) |
| 8221 | haproxy 2.2.16 → backend | CVE-2021-40346 integer overflow, ACL bypass on `/admin` |
| 8231 | varnish 7.6 (+http2) → backend | CVE-2026-50052 HTTP/2 pseudo-header prefix |

## Run

```bash
cd lab
sudo docker compose up -d --build gunicorn2004      # one target
sudo docker compose up -d --build                   # everything
sudo docker compose logs -f haproxy                 # watch one
sudo docker compose down                            # tear down
```

## Point smugit at a target

```bash
# gunicorn direct — level 3 runs the gunicorn CVE plugins
python -m smugit test -t http://127.0.0.1:8201/ -x /admin --level 3 -v

# haproxy ACL-bypass CVE
python -m smugit test -t http://127.0.0.1:8221/ -x /admin --level 3 -v

# varnish H2 CVE
python -m smugit test -t http://127.0.0.1:8231/ -x /admin --level 3 --only H2.CL,H2.TE -v
```

## Calibration scenarios (clean, single-attack ground truth)

Built from two configurable images — `labback` (back-end: `POLICY=cl|te_substr|te_exact`,
`CL0_PATHS`, `/admin`+`SECRET`, `/reflect`, `/whoami`, `/make_admin`+`/status`) and
`labproxy` (front: `FRONT_FRAME=cl|te_substr`, `WAF_BLOCK`, `CONN_MODE`, `STRIP_TE`,
`INJECT_HEADERS`) — plus raw HTTP/2 fronts and a pooling front for coercion. Each stack
isolates exactly one attack class so a verdict can be checked against known truth.

```bash
cd lab
sudo docker compose -f docker-compose.calib.yml  up -d --build   # 8301-8307
sudo docker compose -f docker-compose.calib2.yml up -d --build   # 8311-8313, 8321, 8331
sudo docker compose -f docker-compose.calib3.yml up -d --build   # 8341 (coerce + admin bot)
```

| port | stack | attack / expectation |
|------|-------|----------------------|
| 8301 | CL front → TE back | genuine **CL.TE** (flag `FLAG_CLTE_9b1c` via `/admin`) |
| 8302 | TE front → CL back | genuine **TE.CL** (`FLAG_TECL_3d7e`) |
| 8303 | substr-TE front (WAF, blocks `/admin`) → exact-TE back | **TE.TE / WAF-bypass**: only an *obfuscated* TE desyncs (`FLAG_WAF_a4f2`) |
| 8304 | CL front → body-ignoring back | **CL.0** (`smug --cl0-scan`) |
| 8305 | TE-stripping front → TE back | **SAFE control** (must be SAFE/SUSP, no DESN) |
| 8306 | first-request Host routing | **conn-state routing** (`--conn-state`) |
| 8307 | first-request path validation | **conn-state validation bypass** |
| 8311 | hyper-h2 downgrade front | **H2.TE / H2.CRLF** (hyper-h2 can't do H2.CL) |
| 8312 | hardened h2 front | **H2 SAFE control** |
| 8313 | raw-frame h2 front (no CL enforcement) | genuine **H2.CL** (`FLAG_H2RAW_8f3a`) |
| 8321 | CL front injecting `X-Forwarded-*` → `/reflect` | **reveal-rewrite** (best-effort) |
| 8331 | Apache 2.4.55 mod_proxy rewrite | **CVE-2023-25690** scaffold (exact split is config-specific) |
| 8341 | pooling CL.TE front + admin bot | **coerce / force-admin** (`FLAG_COERCE_ad21`) |

## Deterministic mocks (no Docker)

For calibrating the timing/stall logic without a real two-hop stack:

```bash
python mocks/mocks.py te  8100   # TE-honoring  -> CL.TE timing should fire
python mocks/mocks.py cl  8101   # CL-honoring
python mocks/mocks.py cl0 8102   # body ignored on GET (CL.0)
```
