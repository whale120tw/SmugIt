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

## Deterministic mocks (no Docker)

For calibrating the timing/stall logic without a real two-hop stack:

```bash
python mocks/mocks.py te  8100   # TE-honoring  -> CL.TE timing should fire
python mocks/mocks.py cl  8101   # CL-honoring
python mocks/mocks.py cl0 8102   # body ignored on GET (CL.0)
```
