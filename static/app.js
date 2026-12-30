"use strict";
const view = document.getElementById("view");
const state = { poll: null, signature: null, draft: "", mx: true };

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === false || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el) try { el[k] = v; } catch { el.setAttribute(k, v); }
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === false || kid === undefined) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

async function api(path, opts) {
  const res = await fetch(path, opts);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
  return res.json();
}

function gradeBadge(grade, big) {
  return h("span", { class: `grade ${grade || "none"}${big ? " big" : ""}` }, grade || "—");
}

const SVC = { tls: "TLS", ssh: "SSH/SFTP", cert: "Certificate", smtp: "SMTP", smtps: "SMTPS", imaps: "IMAPS", pop3s: "POP3S", ike: "IKEv2/IPsec" };
const DEFAULT_PORT = { tls: 443, ssh: 22, smtp: 587, smtps: 465, imaps: 993, pop3s: 995, ike: 500 };
const STATUS_ORDER = { action: 0, partial: 1, unknown: 2, ready: 3, info: 4 };
const TIER_LABEL = { cnsa2: "CNSA 2.0", pqc: "PQC (pre-CNSA 2.0)", classical: "Classical", unknown: "—" };

function finding(f) {
  return h("div", { class: "finding" },
    h("span", { class: `dot ${f.status}` }),
    h("div", { class: "grow" },
      h("div", { class: "ftitle" }, f.title),
      f.detail && h("div", { class: "fdetail" }, f.detail),
      f.fix && h("div", { class: "ffix" }, h("b", {}, "Fix: "), f.fix),
      h("div", { class: "svc" }, SVC[f.service] || f.service)));
}

// ---- Home: paste box + dashboard --------------------------------------------------------------
function renderHome(data) {
  const box = h("textarea", {
    placeholder: "Paste domains and subdomains, one per line (host or host:port)\n\nexample.com\nportal.example.com\napi.example.com:8443",
    value: state.draft,
    oninput: (e) => { state.draft = e.target.value; },
  });
  let submitting = false;
  const btn = h("button", { class: "primary" }, "Assess");
  btn.addEventListener("click", async () => {
    if (submitting || !state.draft.trim()) return;
    submitting = true; btn.disabled = true; btn.textContent = "Submitting…";
    try {
      const r = await api("/api/assess", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hosts: state.draft, include_mx: state.mx }) });
      state.draft = "";
      rerender(true);
      void r;
    } catch (err) {
      alert(err.message);
    } finally {
      submitting = false; btn.disabled = false; btn.textContent = "Assess";
    }
  });

  const s = data.status;
  const active = s.queued + s.running > 0;
  const statusLine = s.total
    ? h("span", { class: "status" }, active ? h("span", { class: "spin" }) : null,
        `${s.done} of ${s.total} hosts assessed` + (active ? ` · ${s.running} running, ${s.queued} queued` : " · complete"))
    : h("span", { class: "status muted" }, "No hosts assessed yet.");

  const mxBox = h("input", { type: "checkbox", id: "mx", checked: state.mx, onchange: (e) => { state.mx = e.target.checked; } });
  const blocks = [
    h("section", { class: "card" },
      h("h2", {}, "Assess hosts"),
      h("p", { class: "muted small" }, "Paste domains and subdomains. Each bare host is port-scanned for crypto services (TLS/web, SSH/SFTP, mail), then every service is checked for its post-quantum key exchange. Passive and read-only."),
      box,
      h("div", { class: "row" }, btn,
        h("label", { class: "check", for: "mx" }, mxBox, "Also enumerate & assess mail servers (MX)"),
        statusLine)),
  ];

  const domains = data.domains || [];
  if (data.progress && data.progress.assessed) blocks.push(progressPanel(data.progress));
  if (domains.length) {
    const ready = domains.filter((d) => d.grade === "A" || d.grade === "B").length;
    const attention = domains.filter((d) => d.action_items > 0).length;
    blocks.push(h("div", { class: "tiles" },
      tile(data.hosts, "Services"),
      tile(domains.length, "Domains"),
      tile(ready, "Grade A/B", "good"),
      tile(attention, "Need action", "bad")));
    blocks.push(h("section", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;margin-top:0" },
        h("h2", { style: "margin:0" }, "Domains — lowest readiness first"),
        h("span", {}, h("a", { class: "small", href: "#/all" }, "All services table"), h("span", { class: "muted small" }, " · "), h("a", { class: "small", href: "/api/export.csv" }, "Export CSV"))),
      h("div", { class: "table-wrap" },
        h("table", {},
          h("thead", {}, h("tr", {},
            h("th", {}, "Grade"), h("th", {}, "Domain"), h("th", { class: "num" }, "Hosts"),
            h("th", { class: "num" }, "Score"), h("th", { class: "num" }, "Action items"), h("th", { class: "num" }, "Ready"))),
          h("tbody", {}, domains.map((d) => h("tr", {},
            h("td", {}, gradeBadge(d.grade)),
            h("td", { class: "name" }, h("a", { href: `#/d/${encodeURIComponent(d.domain)}` }, d.domain)),
            h("td", { class: "num" }, d.hosts),
            h("td", { class: "num" }, d.score === null ? "—" : d.score),
            h("td", { class: "num" }, d.action_items || "—"),
            h("td", { class: "num" }, d.ready_items || "—")))))) ));
  }
  return blocks;
}

function tile(value, label, variant) {
  return h("div", { class: `tile${variant ? " " + variant : ""}` },
    h("div", { class: "value" }, String(value)), h("div", { class: "label" }, label));
}

// NSA CNSA 2.0 transition progress: a stacked bar across every assessed service endpoint.
function progressPanel(p) {
  const seg = (pct, cls, n, label) => pct > 0
    ? h("div", { class: `seg ${cls}`, style: `width:${pct}%`, title: `${label}: ${n} (${pct}%)` }, pct >= 8 ? `${pct}%` : "")
    : null;
  const legend = (cls, n, label) => h("span", { class: "leg" }, h("span", { class: `swatch ${cls}` }), `${label} ${n}`);
  return h("section", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between;margin-top:0" },
      h("h2", { style: "margin:0" }, "CNSA 2.0 transition progress"),
      h("span", { class: "muted small" }, `${p.assessed} service endpoint${p.assessed === 1 ? "" : "s"} assessed`)),
    h("p", { class: "muted small" }, "Per NSA guidance (CNSA 2.0, EO 14412): the goal is ML-KEM-1024 key exchange. ML-KEM-768 counts as progress but is not yet CNSA 2.0."),
    h("div", { class: "progress" },
      seg(p.pct_cnsa2, "cnsa2", p.tiers.cnsa2, "CNSA 2.0"),
      seg(p.pct_pqc, "pqc", p.tiers.pqc, "PQC"),
      seg(p.pct_classical, "classical", p.tiers.classical, "Classical")),
    h("div", { class: "legend" },
      legend("cnsa2", p.tiers.cnsa2, "CNSA 2.0 (ML-KEM-1024)"),
      legend("pqc", p.tiers.pqc, "PQC, pre-CNSA 2.0 (ML-KEM-768)"),
      legend("classical", p.tiers.classical, "Classical")));
}

// ---- Domain detail --------------------------------------------------------------------------
function renderDomain(data) {
  const blocks = [h("a", { class: "back", href: "#/" }, "← All domains")];
  if (!data.rollup) {
    blocks.push(h("section", { class: "card empty" }, `No results for ${data.domain} yet.`));
    return blocks;
  }
  const r = data.rollup;
  blocks.push(h("section", { class: "card hero" },
    gradeBadge(r.grade, true),
    h("div", { class: "grow" },
      h("h1", {}, data.domain),
      h("div", { class: "muted" }, `${r.hosts} host${r.hosts === 1 ? "" : "s"}`
        + (r.score === null ? "" : ` · average readiness ${r.score}/100`)
        + ` · ${r.action_items} action item${r.action_items === 1 ? "" : "s"}`))));

  // one review table, grouped by service category, worst-first within each group
  const groups = {};
  for (const host of data.hosts) (groups[host.category || "Other"] = groups[host.category || "Other"] || []).push(host);
  const rows = [];
  for (const [category, hosts] of Object.entries(groups).sort()) {
    rows.push(h("tr", { class: "subhead" }, h("td", { colspan: 7 }, `${category} · ${hosts.length}`)));
    hosts.sort((a, b) => (a.score == null) - (b.score == null) || (a.score ?? 0) - (b.score ?? 0));
    for (const host of hosts) {
      const port = host.port && host.port !== (DEFAULT_PORT[host.kind] || 443) ? `:${host.port}` : "";
      rows.push(h("tr", {},
        h("td", {}, host.service),
        h("td", { class: "mono" }, host.host + port),
        h("td", {}, gradeBadge(host.grade)),
        h("td", {}, host.tier && host.tier !== "unknown" ? h("span", { class: `tierbadge ${host.tier}` }, TIER_LABEL[host.tier]) : h("span", { class: "muted" }, "—")),
        h("td", { class: "mono small" }, kexName(host)),
        h("td", {}, digicertCell(host)),
        h("td", {}, issuesCell(host))));
    }
  }
  blocks.push(h("section", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between;margin-top:0" },
      h("h2", { style: "margin:0" }, "Services"),
      h("a", { class: "small", href: `/api/domain?d=${encodeURIComponent(data.domain)}` }, "Raw JSON")),
    h("div", { class: "table-wrap" }, h("table", { class: "report" },
      h("thead", {}, h("tr", {},
        h("th", {}, "Service"), h("th", {}, "Endpoint"), h("th", {}, "Grade"),
        h("th", {}, "Readiness"), h("th", {}, "Key exchange"), h("th", {}, "DigiCert PQC"), h("th", {}, "Issues / fix"))),
      h("tbody", {}, rows)))),
    h("p", { class: "muted small", style: "margin:8px 2px 0" },
      "DigiCert PQC mirrors the digicert.com/pqc-checker criteria (TLS 1.3 + an ML-KEM key exchange), computed locally — no call to DigiCert. “Readiness” is the stricter CNSA 2.0 tier (ML-KEM-1024)."));
  return blocks;
}

function kexName(host) {
  const f = (host.findings || []).find((x) => ["tls", "ssh", "smtp", "smtps", "imaps", "pop3s", "ike"].includes(x.service) && ["ready", "partial", "action"].includes(x.status));
  if (!f) return (host.status === "unreachable" || host.score === null) ? "not scanned" : "—";
  const m = f.title.match(/\(([^)]+)\)/);
  return m ? m[1] : "—";
}

function issuesCell(host) {
  if (host.status === "error") return h("span", { class: "muted" }, "error — not scanned");
  if (host.status === "unreachable" || host.score === null)
    return h("span", { class: "muted" }, "not scanned (unreachable)");
  const bad = (host.findings || []).filter((x) => x.status === "action" || x.status === "partial");
  if (!bad.length) return h("span", { class: "ok-clean" }, "clean");
  return h("div", { class: "issues" }, bad.map((f) => h("div", { class: "issue" },
    h("span", { class: `idot ${f.status}` }),
    h("span", {}, f.title, f.fix ? h("span", { class: "muted" }, " — " + f.fix) : null))));
}

// DigiCert PQC Checker equivalent (digicert.com/pqc-checker): TLS 1.3 + an ML-KEM key exchange.
// Computed locally from the probe data; no call to DigiCert. null -> not a TLS service / not scanned.
function digicertCell(host) {
  const d = host.digicert;
  if (!d) return h("span", { class: "muted" }, "—");
  return h("span", { class: `dcbadge ${d.pass ? "pass" : "fail"}`,
    title: `DigiCert PQC criteria — TLS 1.3: ${d.tls13 ? "yes" : "no"} · quantum-safe key exchange: ${d.pq_groups ? "yes" : "no"}` },
    d.pass ? "PASS" : "FAIL");
}

// ---- All services: one flat review table across every domain --------------------------------
function renderAll(hosts) {
  const blocks = [h("a", { class: "back", href: "#/" }, "← Dashboard")];
  const sorted = [...hosts].sort((a, b) => (a.score == null) - (b.score == null) || (a.score ?? 0) - (b.score ?? 0));
  const rows = sorted.map((host) => {
    const port = host.port && host.port !== (DEFAULT_PORT[host.kind] || 443) ? `:${host.port}` : "";
    return h("tr", {},
      h("td", { class: "name" }, h("a", { href: `#/d/${encodeURIComponent(host.domain)}` }, host.domain)),
      h("td", {}, host.service),
      h("td", { class: "mono" }, host.host + port),
      h("td", {}, gradeBadge(host.grade)),
      h("td", {}, host.tier && host.tier !== "unknown" ? h("span", { class: `tierbadge ${host.tier}` }, TIER_LABEL[host.tier]) : h("span", { class: "muted" }, "—")),
      h("td", { class: "mono small" }, kexName(host)),
      h("td", {}, digicertCell(host)),
      h("td", {}, issuesCell(host)));
  });
  blocks.push(h("section", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between;margin-top:0" },
      h("h2", { style: "margin:0" }, `All services · ${hosts.length}`),
      h("a", { class: "small", href: "/api/export.csv" }, "Export CSV")),
    hosts.length
      ? h("div", { class: "table-wrap" }, h("table", { class: "report" },
          h("thead", {}, h("tr", {},
            h("th", {}, "Domain"), h("th", {}, "Service"), h("th", {}, "Endpoint"), h("th", {}, "Grade"),
            h("th", {}, "Readiness"), h("th", {}, "Key exchange"), h("th", {}, "DigiCert PQC"), h("th", {}, "Issues / fix"))),
          h("tbody", {}, rows)))
      : h("div", { class: "empty" }, "Nothing assessed yet.")));
  return blocks;
}

// ---- Router + poll --------------------------------------------------------------------------
function route() {
  const m = location.hash.match(/^#\/d\/(.+)$/);
  return m ? decodeURIComponent(m[1]) : null;
}

let rendering = false;
async function rerender(force) {
  if (rendering) return;
  rendering = true;
  clearTimeout(state.poll);
  let active = false;
  try {
    const domain = route();
    const typing = document.activeElement && document.activeElement.tagName === "TEXTAREA";
    if (location.hash === "#/all") {
      const data = await api("/api/all");
      const pf = await api("/api/portfolio");
      active = pf.status.queued + pf.status.running > 0;
      const sig = JSON.stringify(["all", pf.status, data.hosts.map((x) => [x.host, x.port, x.grade, x.tier])]);
      if (force || sig !== state.signature) { view.replaceChildren(...renderAll(data.hosts)); state.signature = sig; }
    } else if (domain) {
      const data = await api(`/api/domain?d=${encodeURIComponent(domain)}`);
      const sig = JSON.stringify(["d", domain, data.hosts.map((x) => [x.host, x.grade, x.status])]);
      if (force || sig !== state.signature) { view.replaceChildren(...renderDomain(data)); state.signature = sig; }
    } else {
      const data = await api("/api/portfolio");
      active = data.status.queued + data.status.running > 0;
      const sig = JSON.stringify(["home", data.status, data.domains.map((d) => [d.domain, d.grade, d.hosts, d.action_items])]);
      if (force || (sig !== state.signature && !typing)) { view.replaceChildren(...renderHome(data)); state.signature = sig; }
    }
  } catch (err) {
    view.replaceChildren(h("section", { class: "card empty error-text" }, err.message));
  } finally {
    rendering = false;
    state.poll = setTimeout(() => rerender(false), active ? 1500 : 8000);
  }
}

window.addEventListener("hashchange", () => { state.signature = null; rerender(true); });
rerender(true);
