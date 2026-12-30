"""Low-level, read-only crypto probes for quantum readiness.

Everything here is passive: a single TLS 1.3 ClientHello (no key generation, no full handshake),
a standard certificate fetch, legacy-protocol handshake attempts, and an SSH KEXINIT read. No
credentials, no data, no exploitation. Stdlib only.
"""
import os
import socket
import ssl
import struct
import urllib.parse

# --- TLS 1.3 key-exchange groups ---------------------------------------------------------------
# ML-KEM hybrids = quantum-resistant key exchange.
# TLS 1.3 NamedGroup codepoints for post-quantum key agreement. Values are the registered
# wire codepoints (not vendor labels): ML-KEM hybrids are RFC 10024, pure ML-KEM is
# draft-ietf-tls-mlkem (IANA 512/513/514 = 0x0200-0x0202). Kyber draft hybrids predate the
# standard but are still offered by some servers.
PQC_GROUPS = {
    # ML-KEM hybrids (RFC 10024)
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    # Pure ML-KEM (draft-ietf-tls-mlkem)
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    # Pre-standard Kyber hybrid still seen in the wild (Cloudflare draft)
    0x6399: "X25519Kyber768Draft00",
}
CLASSIC_GROUPS = {
    0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001E: "X448",
    0x001F: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13", 0x0021: "brainpoolP512r1tls13",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
}
# CNSA 2.0 mandates ML-KEM-1024 (FIPS 203) for key establishment. Both the ML-KEM-1024 hybrid
# and standalone ML-KEM-1024 meet that bar; every ML-KEM-768/512 group is post-quantum but below it.
CNSA2_TLS_GROUPS = {0x11ED, 0x0202}  # SecP384r1MLKEM1024 (hybrid), MLKEM1024 (standalone)

# --- SSH key-exchange: substrings that mark a post-quantum method ------------------------------
SSH_PQC_MARKERS = ("mlkem", "kyber", "sntrup", "ntru")

# Certificate signature-algorithm OIDs → friendly name (all classical; PQC certs are not yet in use).
SIG_OIDS = {
    "1.2.840.113549.1.1.11": "RSA-SHA256", "1.2.840.113549.1.1.12": "RSA-SHA384",
    "1.2.840.113549.1.1.13": "RSA-SHA512", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256", "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
}


def _u16(n):
    return bytes([(n >> 8) & 0xFF, n & 0xFF])


def mx_hosts(domain, timeout=10):
    """Resolve a domain's mail exchangers via DNS-over-HTTPS (Google, then Cloudflare)."""
    import json
    import urllib.request
    for base in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            url = f"{base}?name={urllib.parse.quote(domain)}&type=MX"
            req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
            answers = [a["data"] for a in data.get("Answer", []) if a.get("type") == 15]
            hosts = []
            for a in answers:                                  # "10 mail.example.com."
                parts = a.split()
                name = parts[-1].rstrip(".").lower()
                pref = int(parts[0]) if parts[0].isdigit() else 999
                if name:
                    hosts.append((pref, name))
            return [name for _, name in sorted(hosts)]
        except Exception:  # noqa: BLE001 — try the next resolver
            continue
    return []


def resolve_public(host):
    """Resolve host; raise if it only maps to private/loopback addresses (basic SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise LookupError(f"cannot resolve {host}: {exc}") from exc
    addrs = {info[4][0] for info in infos}
    import ipaddress
    public = [a for a in addrs if not _is_private(ipaddress.ip_address(a))]
    if not public:
        raise PermissionError(f"{host} resolves only to non-public addresses ({', '.join(sorted(addrs))})")
    return public


def _is_private(ip):
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def _connect(host, port, timeout):
    resolve_public(host)
    return socket.create_connection((host, port), timeout=timeout)


# Curated set of crypto-bearing ports → the service kind to assess when the port is open.
DISCOVERY_PORTS = [
    (443, "tls"), (8443, "tls"),            # web / TLS
    (22, "ssh"), (2222, "ssh"),             # SSH / SFTP
    (25, "smtp"), (587, "smtp"),            # SMTP (STARTTLS)
    (465, "smtps"),                         # SMTP implicit TLS
    (993, "imaps"), (995, "pop3s"),         # IMAP / POP3 implicit TLS
]


def port_open(host, port, timeout=4):
    """Quick TCP connect check (public IPs only). Returns True if the port accepts a connection."""
    try:
        sock = _connect(host, port, timeout)
        sock.close()
        return True
    except (OSError, LookupError, PermissionError, ValueError):
        return False


def discover(host, timeout=3):
    """Connect-scan the curated crypto ports in parallel; return [(port, kind), ...] for open ones."""
    import concurrent.futures as cf
    try:
        resolve_public(host)          # one SSRF/resolution check up front
    except (LookupError, PermissionError):
        return []
    with cf.ThreadPoolExecutor(max_workers=len(DISCOVERY_PORTS)) as pool:
        opened = pool.map(lambda pk: port_open(host, pk[0], timeout), DISCOVERY_PORTS)
    return [pk for pk, ok in zip(DISCOVERY_PORTS, opened) if ok]


# --- TLS 1.3 preferred-group probe -------------------------------------------------------------
def _client_hello(host):
    """A TLS 1.3 ClientHello with an EMPTY key_share, so the server answers with a
    HelloRetryRequest naming its single most-preferred group — no key generation needed."""
    # Advertise every group we can classify so the HelloRetryRequest reveals the server's true
    # top preference — CNSA 2.0 ML-KEM-1024 groups first, then other PQC, then classical.
    groups = [0x11ED, 0x0202, 0x11EC, 0x11EB, 0x0201, 0x0200, 0x6399, 0x001D, 0x0017, 0x0018]
    exts = b"\x00\x2b" + _u16(3) + b"\x02\x03\x04"                      # supported_versions: TLS 1.3
    gl = b"".join(_u16(g) for g in groups)
    exts += b"\x00\x0a" + _u16(len(gl) + 2) + _u16(len(gl)) + gl         # supported_groups
    sa = b"\x04\x03\x05\x03\x06\x03\x08\x04\x08\x05\x08\x06\x04\x01\x05\x01\x06\x01"
    exts += b"\x00\x0d" + _u16(len(sa) + 2) + _u16(len(sa)) + sa         # signature_algorithms
    exts += b"\x00\x33" + _u16(2) + _u16(0)                             # key_share: empty → force HRR
    h = host.encode("idna") if host else b""
    sni = _u16(len(h) + 3) + b"\x00" + _u16(len(h)) + h
    exts += b"\x00\x00" + _u16(len(sni)) + sni                         # server_name
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + _u16(6)
            + b"\x13\x01\x13\x02\x13\x03" + b"\x01\x00" + _u16(len(exts)) + exts)
    hs = b"\x01" + bytes([(len(body) >> 16) & 0xFF, (len(body) >> 8) & 0xFF, len(body) & 0xFF]) + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


def _selected_group(server_hello_body):
    try:
        p = 4 + 2 + 32
        p += 1 + server_hello_body[p]
        p += 2 + 1
        ext_len = (server_hello_body[p] << 8) | server_hello_body[p + 1]
        p += 2
        end = min(len(server_hello_body), p + ext_len)
        while p + 4 <= end:
            et = (server_hello_body[p] << 8) | server_hello_body[p + 1]
            el = (server_hello_body[p + 2] << 8) | server_hello_body[p + 3]
            p += 4
            if et == 0x33 and el >= 2:
                return (server_hello_body[p] << 8) | server_hello_body[p + 1]
            p += el
    except (IndexError, ValueError):
        return None
    return None


def _starttls_smtp(sock, host, timeout):
    """Drive an SMTP session up to STARTTLS so the TLS ClientHello can follow. Raises on refusal."""
    sock.settimeout(timeout)

    def expect(code):
        # SMTP replies are multiline: "NNN-text" continues, "NNN text" (space) ends.
        buf = b""
        while True:
            chunk = sock.recv(512)
            if not chunk:
                break
            buf += chunk
            if buf.endswith(b"\r\n"):
                last = [l for l in buf.split(b"\r\n") if l][-1]
                if len(last) >= 4 and last[:3].isdigit() and last[3:4] == b" ":
                    break
        if not buf.lstrip().startswith(code):
            raise OSError(f"SMTP expected {code!r}, got {buf[:80]!r}")
        return buf

    expect(b"220")                                             # server greeting
    sock.sendall(b"EHLO quantum-readiness.local\r\n")
    ehlo = expect(b"250")
    if b"STARTTLS" not in ehlo.upper():
        raise OSError("server does not advertise STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    expect(b"220")                                             # ready to start TLS


def tls_key_exchange(host, port=443, timeout=10, starttls=None):
    """Return (status, name) where status is 'pqc' | 'classical' | 'unknown'.
    starttls='smtp' first upgrades a plaintext SMTP connection before the TLS ClientHello."""
    try:
        sock = _connect(host, port, timeout)
    except (OSError, LookupError, PermissionError, ValueError) as exc:
        return "unknown", str(exc)
    try:
        if starttls == "smtp":
            _starttls_smtp(sock, host, timeout)
        sock.sendall(_client_hello(host))
        header = b""
        while len(header) < 5:
            chunk = sock.recv(5 - len(header))
            if not chunk:
                break
            header += chunk
        if len(header) < 5 or header[0] == 0x15:
            return "unknown", "no TLS 1.3 HelloRetryRequest (server did not offer TLS 1.3 as asked)"
        length = (header[3] << 8) | header[4]
        body = b""
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                break
            body += chunk
    except OSError as exc:
        return "unknown", str(exc)
    finally:
        sock.close()
    group = _selected_group(body) if body[:1] == b"\x02" else None
    if group in CNSA2_TLS_GROUPS:
        return "cnsa2", PQC_GROUPS[group]
    if group in PQC_GROUPS:
        return "pqc", PQC_GROUPS[group]
    if group in CLASSIC_GROUPS:
        return "classical", CLASSIC_GROUPS[group]
    return "unknown", "could not read a TLS 1.3 group from the reply"


# --- Legacy TLS ---------------------------------------------------------------------------------
def tls_legacy_accepts(host, port=443, timeout=8):
    """Return the list of deprecated protocols the server still completes a handshake with."""
    accepted = []
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        # Intentionally offering a deprecated protocol: this probe's purpose is to detect
        # servers that still complete a TLS 1.0/1.1 handshake. Read-only, no data is sent.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except ValueError:
            continue  # this Python/OpenSSL refuses to even offer it — effectively unsupported
        try:
            with _connect(host, port, timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    accepted.append(name)
        except (OSError, ssl.SSLError, LookupError, PermissionError, ValueError):
            pass
    return accepted


# --- Certificate ------------------------------------------------------------------------------
def _der_sig_alg(der):
    """Pull the signatureAlgorithm OID from a DER certificate: SEQ{ tbs SEQ, sigAlg SEQ{OID}, ... }."""
    def read_len(buf, i):
        n = buf[i]; i += 1
        if n < 0x80:
            return n, i
        count = n & 0x7F
        val = 0
        for _ in range(count):
            val = (val << 8) | buf[i]; i += 1
        return val, i

    try:
        i = 0
        assert der[i] == 0x30; i += 1                     # outer SEQUENCE
        _, i = read_len(der, i)
        assert der[i] == 0x30                             # tbsCertificate SEQUENCE
        i += 1
        tbs_len, i = read_len(der, i)
        i += tbs_len                                      # skip tbsCertificate
        assert der[i] == 0x30; i += 1                     # signatureAlgorithm SEQUENCE
        _, i = read_len(der, i)
        assert der[i] == 0x06; i += 1                     # OID
        oid_len, i = read_len(der, i)
        oid_bytes = der[i:i + oid_len]
        return _decode_oid(oid_bytes)
    except (AssertionError, IndexError):
        return None


def _decode_oid(b):
    if not b:
        return None
    first = b[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val)); val = 0
    return ".".join(parts)


def tls_certificate(host, port=443, timeout=8):
    """Return dict: {ok, issuer, not_after, sig_alg, error}. sig_alg is the cert's signature algorithm."""
    out = {"ok": False, "issuer": None, "not_after": None, "sig_alg": None, "error": None}
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # pin modern TLS for the cert fetch
    try:
        with _connect(host, port, timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                der = tls.getpeercert(binary_form=True)
        out["ok"] = True
        out["issuer"] = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "unknown")
        out["not_after"] = cert.get("notAfter")
        oid = _der_sig_alg(der) if der else None
        out["sig_alg"] = SIG_OIDS.get(oid, oid or "unknown")
    except ssl.SSLCertVerificationError as exc:
        out["error"] = exc.verify_message or str(exc)
    except (ssl.SSLError, OSError, LookupError, PermissionError, ValueError) as exc:
        out["error"] = str(exc)
    return out


# --- SSH key exchange --------------------------------------------------------------------------
def ssh_key_exchange(host, port=22, timeout=8):
    """Read the server's SSH KEXINIT and return (status, algos) where status is
    'pqc' | 'classical' | 'absent' | 'unknown'. 'pqc' if any offered KEX is post-quantum."""
    try:
        sock = _connect(host, port, timeout)
    except (OSError, LookupError, PermissionError, ValueError) as exc:
        # Connection refused / filtered → SSH simply isn't exposed here.
        return "absent", str(exc)
    try:
        sock.settimeout(timeout)
        banner = b""
        while b"\n" not in banner and len(banner) < 512:
            chunk = sock.recv(256)
            if not chunk:
                break
            banner += chunk
        if not banner.startswith(b"SSH-"):
            return "unknown", "no SSH banner"
        sock.sendall(b"SSH-2.0-QuantumReadiness_probe\r\n")
        data = _read_ssh_packet(sock)
        algos = _parse_kexinit(data)
        if not algos:
            return "unknown", "could not parse KEXINIT"
        pqc = [a for a in algos if any(m in a.lower() for m in SSH_PQC_MARKERS)]
        if pqc:
            return ("cnsa2" if any("mlkem1024" in a.lower() for a in pqc) else "pqc"), algos
        return "classical", algos
    except OSError as exc:
        return "unknown", str(exc)
    finally:
        sock.close()


def _read_ssh_packet(sock):
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            break
        hdr += chunk
    if len(hdr) < 4:
        return b""
    plen = int.from_bytes(hdr, "big")
    body = b""
    while len(body) < plen and len(body) < 65535:
        chunk = sock.recv(min(4096, plen - len(body)))
        if not chunk:
            break
        body += chunk
    return body


def _parse_kexinit(body):
    # body = padding_length(1) + payload; payload[0] = 20 (SSH_MSG_KEXINIT), +16 cookie, then name-lists
    try:
        pad = body[0]
        payload = body[1:len(body) - pad] if pad else body[1:]
        if not payload or payload[0] != 20:
            return []
        p = 1 + 16                                        # msg type + cookie
        length = int.from_bytes(payload[p:p + 4], "big")  # first name-list = kex_algorithms
        p += 4
        names = payload[p:p + length].decode("ascii", "replace")
        return [n for n in names.split(",") if n]
    except (IndexError, ValueError):
        return []


# --- IKEv2 / IPsec key-exchange probe ----------------------------------------------------------
# A single IKE_SA_INIT (RFC 7296) over UDP/500 that offers many key-exchange (Transform Type 4)
# groups and reads which one the responder prefers — either from the SA it returns, or from an
# INVALID_KE_PAYLOAD notify naming its choice. No full handshake, no crypto: read-only.
# ML-KEM groups are from draft-ietf-ipsecme-ikev2-mlkem; multiple KE is RFC 9370.
IKE_KE_GROUPS = {
    1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072",
    16: "MODP-4096", 17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384",
    21: "ECP-521", 24: "MODP-2048-256", 31: "Curve25519", 32: "Curve448",
    33: "GOST3410-2012-256", 34: "GOST3410-2012-512",
    35: "ml-kem-512", 36: "ml-kem-768", 37: "ml-kem-1024",
}
IKE_PQC_GROUPS = {35, 36, 37}
IKE_CNSA2_GROUPS = {37}                       # ml-kem-1024

# IKEv2 transform types / ids we offer (all well-known IANA codepoints).
_IKE_ENCR = [(20, 256), (12, 256)]            # AES-GCM-16, AES-CBC — with 256-bit key-length attr
_IKE_PRF = [7, 6, 5]                          # HMAC-SHA2-512 / 384 / 256
_IKE_INTEG = [14, 13, 12, 0]                  # HMAC-SHA2-512/384/256-trunc, NONE (for AEAD)
_IKE_OFFER_GROUPS = [37, 36, 35, 31, 21, 20, 19, 15, 14]   # ML-KEM first, then classical
_IKE_KE_PAYLOAD_GROUP = 31                    # the group our KE value is for (Curve25519, 32 bytes)

NOTIFY_INVALID_KE = 17
NOTIFY_NO_PROPOSAL = 14
NOTIFY_COOKIE = 16390


def _ike_transform(last, ttype, tid, keylen=None):
    attrs = b""
    if keylen is not None:                    # Key Length attribute (type 14), TV form
        attrs = struct.pack(">HH", 0x800E, keylen)
    body = struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs
    return body


def _ike_sa_init():
    """Build an IKE_SA_INIT request: SA (many KE groups) + KE + Nonce."""
    transforms = []
    items = ([("ENCR", tid, kl) for tid, kl in _IKE_ENCR]
             + [("PRF", tid, None) for tid in _IKE_PRF]
             + [("INTEG", tid, None) for tid in _IKE_INTEG]
             + [("KE", g, None) for g in _IKE_OFFER_GROUPS])
    tmap = {"ENCR": 1, "PRF": 2, "INTEG": 3, "KE": 4}
    for i, (kind, tid, kl) in enumerate(items):
        transforms.append(_ike_transform(i == len(items) - 1, tmap[kind], tid, kl))
    tbytes = b"".join(transforms)
    # Proposal: last(0), reserved, length, num(1), protocol IKE(1), SPI size(0), #transforms
    prop = struct.pack(">BBHBBBB", 0, 0, 8 + len(tbytes), 1, 1, 0, len(items)) + tbytes
    # SA payload (next = KE 34)
    sa = struct.pack(">BBH", 34, 0, 4 + len(prop)) + prop
    # KE payload (next = Nonce 40): group(2) + reserved(2) + 32-byte value
    ke_val = os.urandom(32)
    ke = struct.pack(">BBHHH", 40, 0, 8 + len(ke_val), _IKE_KE_PAYLOAD_GROUP, 0) + ke_val
    # Nonce payload (next = none)
    nonce = os.urandom(32)
    ni = struct.pack(">BBH", 0, 0, 4 + len(nonce)) + nonce
    payloads = sa + ke + ni
    # IKE header (28 bytes): init SPI, resp SPI(0), next=SA(33), version 0x20,
    # exch IKE_SA_INIT(34), flags Initiator(0x08), message id 0, total length.
    total = 28 + len(payloads)
    hdr = os.urandom(8) + b"\x00" * 8 + struct.pack(">BBBBII", 33, 0x20, 34, 0x08, 0, total)
    return hdr + payloads


def _ike_walk_payloads(data):
    """Yield (payload_type, body) for each payload after the 28-byte IKE header."""
    if len(data) < 28:
        return
    nxt = data[16]                            # next payload field in the header
    p = 28
    while nxt != 0 and p + 4 <= len(data):
        plen = struct.unpack(">H", data[p + 2:p + 4])[0]
        if plen < 4 or p + plen > len(data):
            break
        yield nxt, data[p + 4:p + plen]
        nxt = data[p]
        p += plen


def _ike_classify(group):
    name = IKE_KE_GROUPS.get(group, f"group-{group}")
    if group in IKE_CNSA2_GROUPS:
        return "cnsa2", name
    if group in IKE_PQC_GROUPS:
        return "pqc", name
    return "classical", name


def ike_probe(host, port=500, timeout=6):
    """Return (status, name): cnsa2 / pqc / classical / absent / unknown.
    Sends one IKE_SA_INIT over UDP and reads the responder's preferred KE group."""
    try:
        ips = resolve_public(host)                     # SSRF guard; returns public IPs
        ip = next((a for a in ips if ":" not in a), ips[0])   # prefer IPv4 for the UDP socket
    except (LookupError, PermissionError) as exc:
        return "unknown", str(exc)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(_ike_sa_init(), (ip, port))
        data, _ = sock.recvfrom(4096)
    except socket.timeout:
        return "absent", "no IKEv2 response on UDP 500"
    except OSError as exc:
        return "unknown", str(exc)
    finally:
        sock.close()
    if len(data) < 28 or data[18] != 34:      # byte 18 = exchange type; expect IKE_SA_INIT
        return "unknown", "not an IKEv2 response"
    return _ike_parse_response(data)


def _ike_parse_response(data):
    for ptype, body in _ike_walk_payloads(data):
        if ptype == 33 and len(body) >= 8:                 # SA payload → read chosen KE transform
            group = _ike_sa_chosen_group(body)
            if group is not None:
                return _ike_classify(group)
        if ptype == 41 and len(body) >= 4:                 # Notify payload
            ntype = struct.unpack(">H", body[2:4])[0]
            if ntype == NOTIFY_INVALID_KE and len(body) >= 6:
                return _ike_classify(struct.unpack(">H", body[4:6])[0])
            if ntype == NOTIFY_NO_PROPOSAL:
                return "unknown", "no proposal chosen (none of the offered transforms accepted)"
            if ntype == NOTIFY_COOKIE:
                return "unknown", "IKEv2 present (cookie challenge; not followed)"
    return "unknown", "IKEv2 responded without a readable KE selection"


def _ike_sa_chosen_group(sa_body):
    """Parse an SA payload's single proposal for its Transform Type 4 (KE) id."""
    try:
        # proposal substructure starts at 0: last(1),res(1),len(2),num(1),proto(1),spisize(1),ntr(1)
        spi_size = sa_body[6]
        ntr = sa_body[7]
        p = 8 + spi_size
        for _ in range(ntr):
            more, _res, tlen, ttype, _r2, tid = struct.unpack(">BBHBBH", sa_body[p:p + 8])
            if ttype == 4:
                return tid
            p += tlen
    except (IndexError, struct.error):
        return None
    return None
