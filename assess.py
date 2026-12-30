"""Per-service quantum-readiness assessment, CNSA 2.0-aware.

Each open service is graded on the post-quantum tier of its key exchange:
  cnsa2      ML-KEM-1024 hybrid            — meets CNSA 2.0 (the NSA bar)
  pqc        ML-KEM-768 hybrid / Kyber     — quantum-resistant, below CNSA 2.0
  classical  ECDHE / X25519 / RSA          — 'harvest now, decrypt later'
Web TLS also weighs legacy-protocol acceptance and certificate hygiene.
"""
import datetime

import probe

WEIGHTS_TLS = {"kex": 70, "legacy": 15, "cert": 15}   # web TLS, three dimensions
TIER_SCORE = {"cnsa2": 100, "pqc": 60, "classical": 0}

# Services whose key exchange rides on TLS — the only ones the DigiCert check applies to.
TLS_KINDS = {"tls", "smtp", "smtps", "imaps", "pop3s"}


def digicert_check(tier):
    """DigiCert PQC Checker equivalent, computed locally (no call to DigiCert).

    digicert.com/pqc-checker tests exactly two things on a TLS endpoint: that TLS 1.3 is in
    use, and that a quantum-safe key exchange (ML-KEM, e.g. X25519MLKEM768) is offered. Our
    key-exchange probe uses a TLS 1.3 ClientHello, so a named group coming back means TLS 1.3
    negotiated; an ML-KEM group means the PQ check passes. Returns None when the key exchange
    could not be assessed (so the UI shows 'not scanned', never a false FAIL).
    """
    if tier not in ("cnsa2", "pqc", "classical"):
        return None
    pq = tier in ("cnsa2", "pqc")
    return {"tls13": True, "pq_groups": pq, "pass": pq}

# service kind -> how it reads on the dashboard, and which bucket it belongs to
SERVICE = {
    "tls":   {"category": "Web / TLS", "label": "TLS"},
    "ssh":   {"category": "SSH / SFTP", "label": "SSH/SFTP"},
    "smtp":  {"category": "Mail servers", "label": "SMTP"},
    "smtps": {"category": "Mail servers", "label": "SMTPS"},
    "imaps": {"category": "Mail servers", "label": "IMAPS"},
    "pop3s": {"category": "Mail servers", "label": "POP3S"},
    "mx":    {"category": "Mail servers", "label": "MX"},
    "ike":   {"category": "VPN / IPsec", "label": "IKEv2"},
}

MULTIPART_TLDS = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
                  "co.nz", "co.jp", "com.br", "co.in", "com.sg"}


def registrable_domain(host):
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTIPART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def grade_for(score):
    if score is None:
        return None
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def _finding(service, status, title, detail="", fix=""):
    return {"service": service, "status": status, "title": title, "detail": detail, "fix": fix}


def _kex_finding(service, status, name):
    """A key-exchange finding plus its score and CNSA 2.0 tier, for any protocol."""
    if status == "cnsa2":
        return (_finding(service, "ready", f"CNSA 2.0 key exchange ({name})",
                         "ML-KEM-1024 hybrid — meets CNSA 2.0 for key establishment."), 100, "cnsa2")
    if status == "pqc":
        return (_finding(service, "partial", f"Post-quantum, below CNSA 2.0 ({name})",
                         "ML-KEM-768: quantum-resistant, but CNSA 2.0 requires ML-KEM-1024.",
                         "Adopt ML-KEM-1024 (TLS SecP384r1MLKEM1024, SSH mlkem1024-*) as servers add it."), 60, "pqc")
    if status == "classical":
        return (_finding(service, "action", f"Classical key exchange only ({name})",
                         "Exposed to 'harvest now, decrypt later': traffic captured today could be decrypted later.",
                         "Enable an ML-KEM hybrid key exchange — ML-KEM-1024 to reach CNSA 2.0."), 0, "classical")
    return (_finding(service, "unknown", "Key exchange not assessed", str(name)), None, "unknown")


def _result(host, port, kind, status, score, findings, tier):
    svc = SERVICE.get(kind, {"category": "Other", "label": kind.upper()})
    return {
        "host": host, "port": port, "kind": kind, "service": svc["label"], "category": svc["category"],
        "domain": registrable_domain(host),
        "assessed": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "status": status, "score": score, "grade": grade_for(score), "tier": tier,
        "digicert": digicert_check(tier) if kind in TLS_KINDS else None,
        "findings": findings,
        "summary": {s: sum(1 for f in findings if f["status"] == s) for s in ("ready", "partial", "action", "unknown", "info")},
    }


def assess_host(host, port=443, kind="tls"):
    """Probe one service endpoint and return a result dict with findings, score, grade and CNSA 2.0 tier."""
    if kind == "ssh":
        return _assess_ssh(host, port)
    if kind == "ike":
        return _assess_ike(host, port)
    if kind == "smtp":
        status, name = probe.tls_key_exchange(host, port, starttls="smtp")
        return _assess_single(host, port, "smtp", status, name)
    if kind in ("smtps", "imaps", "pop3s"):
        status, name = probe.tls_key_exchange(host, port)          # implicit TLS (465/993/995)
        return _assess_single(host, port, kind, status, name)
    return _assess_web_tls(host, port)


def _assess_single(host, port, kind, status, name):
    """A service graded on its key exchange alone (SSH, SMTP, IMAPS, POP3S)."""
    finding, score, tier = _kex_finding(kind, status, name)
    return _result(host, port, kind, "done" if score is not None else "unreachable", score, [finding], tier)


def _assess_ssh(host, port):
    status, algos = probe.ssh_key_exchange(host, port)
    if status in ("cnsa2", "pqc", "classical"):
        return _assess_single(host, port, "ssh", status, algos[0] if algos else "")
    note = "No SSH / SFTP service reachable" if status == "absent" else "SSH present but not assessed"
    return _result(host, port, "ssh", "unreachable", None,
                   [_finding("ssh", "unknown", note, algos if isinstance(algos, str) else "")], "unknown")


def _assess_ike(host, port):
    """IKEv2 / IPsec, graded on the key-exchange group the responder prefers.

    ML-KEM in IKEv2 is a standalone key-exchange group (draft-ietf-ipsecme-ikev2-mlkem),
    not a hybrid, so the wording differs from the TLS/SSH findings.
    """
    status, name = probe.ike_probe(host, port)
    if status == "cnsa2":
        return _result(host, port, "ike", "done", 100, [_finding(
            "ike", "ready", f"CNSA 2.0 IKE key exchange ({name})",
            "IKEv2 negotiates ML-KEM-1024 — meets CNSA 2.0 for IPsec key establishment.")], "cnsa2")
    if status == "pqc":
        return _result(host, port, "ike", "done", 60, [_finding(
            "ike", "partial", f"Post-quantum, below CNSA 2.0 ({name})",
            "IKEv2 offers ML-KEM-512/768; CNSA 2.0 requires ML-KEM-1024.",
            "Offer ML-KEM-1024 (IKEv2 key-exchange group 37) per RFC 9370 / draft-ietf-ipsecme-ikev2-mlkem.")], "pqc")
    if status == "classical":
        return _result(host, port, "ike", "done", 0, [_finding(
            "ike", "action", f"Classical IKE key exchange only ({name})",
            "IPsec negotiates a classical group (MODP/ECP/Curve) — exposed to harvest-now, decrypt-later.",
            "Add an ML-KEM key exchange in IKEv2 (group 37 = ML-KEM-1024) via RFC 9370 multiple key exchanges.")], "classical")
    note = "No IKEv2 / IPsec responder on UDP 500" if status == "absent" else f"IKEv2 present but key exchange not assessed — {name}"
    return _result(host, port, "ike", "unreachable", None, [_finding("ike", "unknown", note, "")], "unknown")


def _assess_web_tls(host, port):
    findings, earned, applicable, tier = [], 0, 0, "unknown"
    kstatus, kname = probe.tls_key_exchange(host, port)
    if kstatus in ("cnsa2", "pqc", "classical"):
        f, kscore, tier = _kex_finding("tls", kstatus, kname)
        findings.append(f)
        applicable += WEIGHTS_TLS["kex"]
        earned += round(WEIGHTS_TLS["kex"] * kscore / 100)
        up = True
    else:
        findings.append(_finding("tls", "unknown", "TLS key exchange not assessed", kname))
        up = False
    if up:
        legacy = probe.tls_legacy_accepts(host, port)
        applicable += WEIGHTS_TLS["legacy"]
        if legacy:
            findings.append(_finding("tls", "action", f"Accepts deprecated {' and '.join(legacy)}",
                                     "Deprecated protocols weaken the channel independent of the key exchange.",
                                     "Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer."))
        else:
            earned += WEIGHTS_TLS["legacy"]
            findings.append(_finding("tls", "ready", "No deprecated TLS versions", "TLS 1.0 and 1.1 are refused."))
        cert = probe.tls_certificate(host, port)
        applicable += WEIGHTS_TLS["cert"]
        if cert["ok"]:
            earned += WEIGHTS_TLS["cert"]
            findings.append(_finding("cert", "info", f"Certificate signature: {cert['sig_alg']} (classical)",
                                     f"Issued by {cert['issuer']}, valid until {cert['not_after']}. Public CAs do not yet "
                                     "issue post-quantum (ML-DSA) signatures; CNSA 2.0 will require ML-DSA-87 once available."))
        else:
            findings.append(_finding("cert", "action", "Certificate problem", cert["error"] or "validation failed",
                                     "Install a valid certificate from a trusted CA, with the full chain."))
    score = round(earned / applicable * 100) if applicable else None
    return _result(host, port, "tls", "done" if applicable else "unreachable", score, findings, tier)


def rollup(results):
    """Group results by registrable domain with an averaged grade, worst-first."""
    domains = {}
    for r in results:
        domains.setdefault(r["domain"], []).append(r)
    out = []
    for domain, hosts in domains.items():
        scored = [h["score"] for h in hosts if h["score"] is not None]
        score = round(sum(scored) / len(scored)) if scored else None
        out.append({
            "domain": domain, "hosts": len(hosts), "score": score, "grade": grade_for(score),
            "action_items": sum(1 for h in hosts for f in h["findings"] if f["status"] == "action"),
            "partial_items": sum(1 for h in hosts for f in h["findings"] if f["status"] == "partial"),
            "ready_items": sum(1 for h in hosts for f in h["findings"] if f["status"] == "ready"),
            "tiers": _tier_counts(hosts),
        })
    out.sort(key=lambda d: (d["score"] is None, d["score"] if d["score"] is not None else 0))
    return out


def _tier_counts(results):
    counts = {"cnsa2": 0, "pqc": 0, "classical": 0, "unknown": 0}
    for r in results:
        counts[r.get("tier", "unknown")] = counts.get(r.get("tier", "unknown"), 0) + 1
    return counts


def progress(results):
    """Fleet-wide CNSA 2.0 transition progress: how many endpoints at each tier."""
    t = _tier_counts(results)
    assessed = t["cnsa2"] + t["pqc"] + t["classical"]
    pct = lambda n: round(100 * n / assessed) if assessed else 0  # noqa: E731
    return {"tiers": t, "assessed": assessed,
            "pct_cnsa2": pct(t["cnsa2"]), "pct_pqc": pct(t["pqc"]), "pct_classical": pct(t["classical"])}
