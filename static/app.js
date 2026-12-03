"use strict";
const view = document.getElementById("view");
const state = { poll: null, signature: null, draft: "" };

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

const SVC = { tls: "TLS", ssh: "SSH", cert: "Certificate", smtp: "SMTP" };
const DEFAULT_PORT = { tls: 443, ssh: 22, smtp: 587 };
const STATUS_ORDER = { action: 0, unknown: 1, ready: 2, info: 3 };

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
      const r = await api("/api/assess", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hosts: state.draft }) });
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

  const blocks = [
    h("section", { class: "card" },
      h("h2", {}, "Assess hosts"),
      h("p", { class: "muted small" }, "Probes each host for post-quantum readiness: TLS 1.3 key exchange, legacy TLS, certificate, and SSH key exchange. Passive and read-only."),
      box,
      h("div", { class: "row" }, btn, statusLine)),
  ];

  const domains = data.domains || [];
  if (domains.length) {
    const ready = domains.filter((d) => d.grade === "A" || d.grade === "B").length;
    const attention = domains.filter((d) => d.action_items > 0).length;
    blocks.push(h("div", { class: "tiles" },
      tile(data.hosts, "Hosts"),
      tile(domains.length, "Domains"),
      tile(ready, "Grade A/B", "good"),
      tile(attention, "Need action", "bad")));
    blocks.push(h("section", { class: "card" },
      h("div", { class: "row", style: "justify-content:space-between;margin-top:0" },
        h("h2", { style: "margin:0" }, "Domains — lowest readiness first"),
        h("a", { class: "small", href: "/api/export.csv" }, "Export CSV")),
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

  for (const host of data.hosts) {
    const findings = [...(host.findings || [])].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);
    blocks.push(h("div", { class: "hostcard" },
      h("div", { class: "head" },
        gradeBadge(host.grade),
        h("div", { class: "host grow" },
          host.kind && host.kind !== "tls" ? h("span", { class: "kindtag" }, (host.kind === "ssh" ? "SSH/SFTP" : host.kind.toUpperCase())) : null,
          host.host + (host.port && host.port !== (DEFAULT_PORT[host.kind] || 443) ? `:${host.port}` : "")),
        h("span", { class: "muted small" }, host.status === "unreachable" ? "unreachable" : host.status === "error" ? "error" : `${host.score}/100`)),
      host.error ? h("div", { class: "error-text small" }, host.error) : null,
      findings.length ? findings.map(finding) : h("div", { class: "muted small" }, "No services responded.")));
  }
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
    if (domain) {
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
