"use strict";
const report = JSON.parse(document.querySelector("#report").textContent);
const el = id => document.getElementById(id);
const n = value => new Intl.NumberFormat("en-US").format(value);
const stageNames = {baseline:"Before fix", repaired:"After fix", regression:"Regression"};
const policyNames = {relaxed:"Relaxed", strict:"Strict"};
let stageKey = "baseline", policyKey = "relaxed", sourceKey = null;

function make(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function switches(parent, items, key, names, select) {
  el(parent).replaceChildren(...items.map(item => {
    const button = make("button", names[item.id] || item.label);
    button.type = "button";
    button.setAttribute("aria-pressed", String(item.id === key));
    button.onclick = () => {
      select(item.id);
      el(parent).querySelector('button[aria-pressed="true"]').focus({preventScroll:true});
    };
    return button;
  }));
}

function authCell(methods) {
  const td = make("td");
  if (!methods.length) td.textContent = "No result";
  for (const a of methods) {
    const line = make("span", a.domain || "Unspecified domain", "authline");
    const detail = [a.result, a.domain_matches ? "domain aligned" : "domain unaligned"];
    if (a.selector) detail.push("selector " + a.selector);
    if (a.scope) detail.push(a.scope);
    line.append(make("small", detail.join(" · ")));
    td.append(line);
  }
  return td;
}

function records(policy, source) {
  const matching = policy.rows.filter(r => r.source_id === source.id);
  const days = [...new Set(matching.map(r => r.day))].sort();
  const oldDay = el("day").value;
  const opts = [new Option("All dates", ""), ...days.map(d => new Option(d,d))];
  el("day").replaceChildren(...opts);
  if (days.includes(oldDay)) el("day").value = oldDay;
  const day = el("day").value;
  const rows = matching.filter(r => !day || r.day === day);
  el("scope").textContent = source.label + " · " + n(rows.length) + " aggregate rows · Reported count " +
    n(rows.reduce((sum,r) => sum + r.count,0));
  el("rows").replaceChildren(...rows.map(r => {
    const tr = make("tr"), identity = make("td", r.reporter);
    const raw = make("a", r.report_id);
    raw.href = "fixtures/" + encodeURIComponent(stageKey) + "/" + encodeURIComponent(r.file);
    const info = make("small", r.day + " · ");
    info.append(raw);
    identity.append(info, make("small", r.ip));
    const result = make("td", r.aligned ? "Pass" : "Fail");
    result.append(make("small","Reported disposition: " + r.receiver_disposition));
    tr.append(identity, make("td", r.header_from), authCell(r.spf), authCell(r.dkim),
      result, make("td",n(r.count)));
    return tr;
  }));
  el("day").onchange = () => records(policy,source);
}

function sources(policy) {
  let selected = policy.sources.find(s => s.id === sourceKey);
  if (!selected) {
    selected = policy.sources.find(s => /payroll/i.test(s.label)) || policy.sources[0];
    sourceKey = selected.id;
  }
  el("sources").replaceChildren(...policy.sources.map(s => {
    const button = make("button", undefined, "source-row");
    button.type = "button";
    button.setAttribute("aria-pressed", String(s.id === selected.id));
    button.setAttribute("aria-label", s.label + ", " + n(s.aligned) + " aligned, " + n(s.failed) + " failed");
    const bar = make("span", undefined, "bar");
    bar.setAttribute("aria-hidden","true");
    for (const [cls,count] of [["bar-good",s.aligned],["bar-bad",s.failed]]) {
      const part = make("i",undefined,cls);
      part.style.width = (s.volume ? 100 * count / s.volume : 0) + "%";
      bar.append(part);
    }
    button.append(make("span",s.label),bar,make("span",n(s.failed) + " failed","row-count"));
    button.onclick = () => {
      sourceKey = s.id;
      el("day").value = "";
      sources(policy);
      el("sources").querySelector('[aria-pressed=true]').focus({preventScroll:true});
    };
    return button;
  }));
  const approved = selected.classification.toLowerCase() === "approved";
  el("selected").textContent = selected.label;
  const attestation = policy.rows.find(row => row.source_id === selected.id && row.approval);
  const inventoryLink = make("a",attestation ? "Owner approval " + attestation.approval : "No matching owner approval");
  inventoryLink.href = "fixtures/inventory.json";
  el("classification").replaceChildren(inventoryLink);
  let outcome = n(selected.failed) + " of " + n(selected.volume) + " reported messages failed DMARC.";
  if (!selected.failed) outcome = "All " + n(selected.volume) + " reported messages passed DMARC.";
  el("decision").textContent = outcome + (approved ? "" : " The aggregate report alone cannot establish who sent them.");
  el("spf").textContent=n(selected.spf_aligned);
  el("dkim").textContent=n(selected.dkim_aligned);
  el("total-source").textContent=n(selected.volume);
  records(policy,selected);
}

function render() {
  const stage = report.scenarios.find(s => s.id === stageKey);
  const policy = stage.policies.find(p => p.id === policyKey);
  switches("stages",report.scenarios,stageKey,stageNames,key => {stageKey=key;render();});
  switches("modes",stage.policies,policyKey,policyNames,key => {policyKey=key;render();});
  el("mode-note").textContent = policyKey === "relaxed"
    ? "SPF or DKIM must pass for a domain that shares the visible From address’s organizational domain."
    : "SPF or DKIM must pass for the exact domain in the visible From address.";
  for (const [id,key] of [["risk","approved_at_risk"],["aligned","aligned"],["unknown","unattributed_failed"],["volume","volume"]]) {
    el(id).textContent=n(policy.summary[key]);
  }
  const ingest=stage.ingestion;
  el("intake").textContent = n(ingest.files) + " files received · " + n(ingest.accepted) + " accepted · " +
    n(ingest.duplicates) + " redeliveries skipped · " + n(ingest.quarantined) + " quarantined";
  el("issues").replaceChildren(...ingest.issues.map(i=>make("li",i.file + " — " + i.reason)));
  sources(policy);
}
render();
