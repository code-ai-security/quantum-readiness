# Quantum Readiness

A local web app that assesses the **post-quantum crypto posture** of a list of hosts you paste
in — domains and subdomains — and grades each one A–F, rolled up per registrable domain.

Everything it does is **passive and read-only**: no key generation, no full handshakes, no
credentials, no exploitation. Pure Python 3 standard library (no dependencies).

## Run

```bash
python3 app.py            # http://127.0.0.1:8799
python3 app.py --port 9000 --workers 20
```

Open the page, paste hosts (one per line, `host` or `host:port`), and click **Assess**. Results
stream into the dashboard as workers finish.

## What it probes, per host

| Service | Check | Weight |
|---|---|---|
| **TLS 1.3** | Preferred key-exchange group — ML-KEM hybrid (quantum-resistant) vs classical. A TLS 1.3 ClientHello with an empty `key_share` forces a HelloRetryRequest that names the server's most-preferred group, with no key generation. | 50 |
| **TLS** | Legacy protocol acceptance (TLS 1.0 / 1.1). | 15 |
| **Certificate** | Hygiene (valid chain, expiry, issuer) and signature algorithm. Public CAs do not yet issue PQC signatures, so a classical signature is expected and not penalised. | 15 |
| **SSH / SFTP** | Offered key-exchange algorithms — post-quantum (`mlkem*`, `*kyber*`, `sntrup761*`) vs classical. SFTP rides on SSH, so this grades it too. Default port 22; use `sftp://host:2222` for others. | 20 |
| **SMTP / MX** | Mail-transport readiness: STARTTLS, then the TLS 1.3 key exchange the server prefers. `mx:example.com` resolves the domain's mail exchangers (port 25); `smtp://host:587` probes a submission endpoint directly. | 100 (own grade) |
| **IKEv2 / IPsec** | VPN readiness: one `IKE_SA_INIT` over UDP 500 offering many key-exchange groups; the responder's preferred group is read from its SA or an `INVALID_KE_PAYLOAD` notify. ML-KEM groups (`ml-kem-512/768/1024`, per draft-ietf-ipsecme-ikev2-mlkem / RFC 9370) vs classical MODP/ECP/Curve. ML-KEM-1024 = CNSA 2.0. Opt-in via `ike://host` (not part of the TCP port scan). | 100 (own grade) |

## Input formats

Each pasted line is one endpoint. The scheme (or port) picks the protocol:

| You paste | Probed as |
|---|---|
| `example.com` or `https://example.com` | TLS on 443 (+ opportunistic SSH:22) |
| `portal.example.com:8443` | TLS on 8443 |
| `sftp://files.example.com:2222` or `host:22` | SSH / SFTP |
| `smtp://mail.example.com:587` or `host:587` | SMTP STARTTLS |
| `mx:example.com` | the domain's MX hosts, each over SMTP |
| `ike://vpn.example.com` or `ipsec://host` | IKEv2 / IPsec key exchange on UDP 500 |

SSH/SFTP and SMTP endpoints are graded on their own key exchange alone. Mail (port 25) and some
providers' SMTP are commonly blocked by outbound-port filtering on the network running the app —
those come back as "not assessed" rather than a grade.

The grade is computed only over the services actually present on the host. **TLS key exchange is
weighted most heavily** because it is the direct "harvest now, decrypt later" exposure.

## Layout

- `probe.py` — the raw crypto probes (TLS key exchange, legacy TLS, certificate + DER signature-alg, SSH KEXINIT, IKEv2 `IKE_SA_INIT`).
- `assess.py` — per-host findings, scoring/grading, per-domain rollup.
- `app.py` — `ThreadingHTTPServer` + SQLite (`qr.db`) + a thread-pool worker; JSON API and static serving.
- `static/` — single-page dashboard (`index.html`, `app.js`, `style.css`).

## API

- `POST /api/assess` `{ "hosts": "<pasted blob>" }` → enqueue hosts.
- `GET /api/portfolio` → per-domain rollup (worst-first) + job status.
- `GET /api/domain?d=<domain>` → every host under a domain with full findings.
- `GET /api/all` → every host result.
- `GET /api/export.csv` → CSV of all hosts.
- `POST /api/clear` → wipe stored results.
