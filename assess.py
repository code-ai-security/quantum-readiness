"""Per-host quantum-readiness assessment: run the probes, produce findings, and grade.

A host's grade covers only the services actually present on it. TLS key exchange is weighted
most heavily because it is the direct 'harvest now, decrypt later' exposure.
"""
import datetime

import probe

# Weight per service. SSH is only counted when it is exposed (otherwise reweighted out).
WEIGHTS = {"tls_kex": 50, "tls_legacy": 15, "cert": 15, "ssh_kex": 20}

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


def assess_host(host, port=443, kind="tls"):
    """Probe one endpoint and return a result dict with findings, score and grade.
    kind 'ssh' assesses SSH/SFTP on the given port; 'tls' assesses the TLS stack (+ opportunistic SSH:22)."""
    if kind == "ssh":
        return _assess_ssh(host, port)
    if kind == "smtp":
        return _assess_smtp(host, port)
    findings = []
    earned, applicable = 0, 0

    # 1. TLS 1.3 key exchange -------------------------------------------------------------------
    kstatus, kname = probe.tls_key_exchange(host, port)
    if kstatus == "pqc":
        applicable += WEIGHTS["tls_kex"]; earned += WEIGHTS["tls_kex"]
        findings.append(_finding("tls", "ready", f"Post-quantum TLS key exchange ({kname})",
                                 "The server prefers an ML-KEM hybrid — quantum-resistant key exchange."))
        tls_up = True
    elif kstatus == "classical":
        applicable += WEIGHTS["tls_kex"]
        findings.append(_finding("tls", "action", f"Classical TLS key exchange only ({kname})",
                                 "Traffic captured today could be decrypted by a future quantum computer "
                                 "('harvest now, decrypt later').",
                                 "Enable TLS 1.3 hybrid ML-KEM (X25519MLKEM768) at whatever terminates TLS — "
                                 "often a single CDN setting, or OpenSSL 3.5+/BoringSSL on a self-hosted origin."))
        tls_up = True
    else:
        findings.append(_finding("tls", "unknown", "TLS key exchange not assessed", kname))
        tls_up = False

    # 2. Legacy TLS -----------------------------------------------------------------------------
    if tls_up:
        legacy = probe.tls_legacy_accepts(host, port)
        applicable += WEIGHTS["tls_legacy"]
        if legacy:
            findings.append(_finding("tls", "action", f"Accepts deprecated {' and '.join(legacy)}",
                                     "Deprecated protocols weaken the channel independent of the key exchange.",
                                     "Disable TLS 1.0/1.1 and require TLS 1.2 or newer."))
        else:
            earned += WEIGHTS["tls_legacy"]
            findings.append(_finding("tls", "ready", "No deprecated TLS versions", "TLS 1.0 and 1.1 are refused."))

    # 3. Certificate ----------------------------------------------------------------------------
    if tls_up:
        cert = probe.tls_certificate(host, port)
        applicable += WEIGHTS["cert"]
        if cert["ok"]:
            earned += WEIGHTS["cert"]
            findings.append(_finding("cert", "info",
                                     f"Certificate signature: {cert['sig_alg']} (classical)",
                                     f"Issued by {cert['issuer']}, valid until {cert['not_after']}. Public CAs do "
                                     "not yet issue post-quantum certificate signatures, so this is expected and "
                                     "not scored against the host."))
        else:
            findings.append(_finding("cert", "action", "Certificate problem", cert["error"] or "validation failed",
                                     "Install a valid certificate from a trusted CA with the full chain."))

    # 4. SSH key exchange -----------------------------------------------------------------------
    sstatus, salgos = probe.ssh_key_exchange(host, 22)
    if sstatus == "pqc":
        applicable += WEIGHTS["ssh_kex"]; earned += WEIGHTS["ssh_kex"]
        preferred = salgos[0] if salgos else ""
        findings.append(_finding("ssh", "ready", "Post-quantum SSH key exchange",
                                 f"Server offers {', '.join(a for a in salgos if any(m in a.lower() for m in probe.SSH_PQC_MARKERS))}."
                                 + (f" Most-preferred: {preferred}." if preferred else "")))
    elif sstatus == "classical":
        applicable += WEIGHTS["ssh_kex"]
        findings.append(_finding("ssh", "action", "Classical SSH key exchange only",
                                 "SSH session keys are exposed to 'harvest now, decrypt later'.",
                                 "Upgrade to OpenSSH 9.x+ and enable a PQC KexAlgorithm such as "
                                 "mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com."))
    elif sstatus == "unknown":
        findings.append(_finding("ssh", "unknown", "SSH present but not assessed",
                                 salgos if isinstance(salgos, str) else ""))
    # 'absent' → SSH not exposed: neutral, no finding, no weight.

    score = round(earned / applicable * 100) if applicable else None
    status = "done" if applicable else "unreachable"
    return _result(host, port, "tls", status, score, findings)


def _result(host, port, kind, status, score, findings):
    return {
        "host": host, "port": port, "kind": kind, "domain": registrable_domain(host),
        "assessed": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "status": status, "score": score, "grade": grade_for(score),
        "findings": findings,
        "summary": {s: sum(1 for f in findings if f["status"] == s) for s in ("ready", "action", "unknown", "info")},
    }


def _assess_ssh(host, port):
    """SFTP runs over SSH, so this grades SFTP too: the SSH key exchange is what matters."""
    sstatus, salgos = probe.ssh_key_exchange(host, port)
    if sstatus == "pqc":
        preferred = salgos[0] if salgos else ""
        pqc = ", ".join(a for a in salgos if any(m in a.lower() for m in probe.SSH_PQC_MARKERS))
        f = _finding("ssh", "ready", "Post-quantum SSH / SFTP key exchange",
                     f"Server offers {pqc}." + (f" Most-preferred: {preferred}." if preferred else ""))
        return _result(host, port, "ssh", "done", 100, [f])
    if sstatus == "classical":
        f = _finding("ssh", "action", "Classical SSH / SFTP key exchange only",
                     "SFTP runs over SSH; its session keys are exposed to 'harvest now, decrypt later'.",
                     "Upgrade to OpenSSH 9.x+ and enable a PQC KexAlgorithm such as "
                     "mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com.")
        return _result(host, port, "ssh", "done", 0, [f])
    detail = salgos if isinstance(salgos, str) else ""
    note = "No SSH / SFTP service reachable" if sstatus == "absent" else "SSH present but not assessed"
    return _result(host, port, "ssh", "unreachable", None, [_finding("ssh", "unknown", note, detail)])


def _assess_smtp(host, port):
    """Mail transport (SMTP) readiness: STARTTLS, then the TLS 1.3 key exchange the server prefers."""
    kstatus, kname = probe.tls_key_exchange(host, port, starttls="smtp")
    if kstatus == "pqc":
        f = _finding("smtp", "ready", f"Post-quantum SMTP key exchange ({kname})",
                     "The mail server negotiates an ML-KEM hybrid over STARTTLS.")
        return _result(host, port, "smtp", "done", 100, [f])
    if kstatus == "classical":
        f = _finding("smtp", "action", f"Classical SMTP key exchange only ({kname})",
                     "Mail in transit is exposed to 'harvest now, decrypt later'.",
                     "Enable TLS 1.3 hybrid ML-KEM on the mail server / mail gateway once supported.")
        return _result(host, port, "smtp", "done", 0, [f])
    return _result(host, port, "smtp", "unreachable", None,
                   [_finding("smtp", "unknown", "SMTP STARTTLS not assessed", kname)])


def rollup(results):
    """Group host results by registrable domain with an averaged grade, worst-first."""
    domains = {}
    for r in results:
        domains.setdefault(r["domain"], []).append(r)
    out = []
    for domain, hosts in domains.items():
        scored = [h["score"] for h in hosts if h["score"] is not None]
        score = round(sum(scored) / len(scored)) if scored else None
        action = sum(1 for h in hosts for f in h["findings"] if f["status"] == "action")
        ready = sum(1 for h in hosts for f in h["findings"] if f["status"] == "ready")
        out.append({
            "domain": domain, "hosts": len(hosts), "score": score, "grade": grade_for(score),
            "action_items": action, "ready_items": ready,
            "hostnames": sorted(h["host"] for h in hosts),
        })
    out.sort(key=lambda d: (d["score"] is None, d["score"] if d["score"] is not None else 0))
    return out
