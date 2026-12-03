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

function inspectSample(rows) {
  // Prefer a failing row when one exists. The full receiver record table stays available.
  const example = rows.find(r => !r.aligned) || rows[0];
  el("domain").textContent = example.header_from;
  el("sample-meta").textContent = example.reporter + " · " + example.day + " · " +
    n(example.count) + " observations in this row";
  el("sample-link").href = "fixtures/" + encodeURIComponent(stageKey) + "/" + encodeURIComponent(example.file);
  const tests = [...example.spf.map(a=>({...a, method:"SPF"})), ...example.dkim.map(a=>({...a, method:"DKIM"}))];
  el("sample-evidence").replaceChildren(...tests.map(a => {
    const row = make("tr"), identity = make("td",a.domain,"identifier");
    if (a.selector) identity.append(make("small","selector " + a.selector));
    row.append(make("th",a.method), identity, make("td",a.result), make("td",a.domain_matches ? "Matched" : "Different domain"));
    return row;
  }));
  const failedSignature = example.dkim.find(a=>a.domain_matches && a.result !== "pass");
  const passing = tests.find(a=>a.aligned);
  let diagnosis;
  if (passing) {
    diagnosis = passing.method + " passed for " + passing.domain + ". That identity aligns with the From address under the selected policy.";
  } else if (failedSignature) {
    diagnosis = "The signing domain matches. The signature under " + failedSignature.selector +
      " failed verification in this report. No other passing identity aligned.";
  } else {
    const authenticated = [...new Set(tests.filter(a=>a.result==="pass").map(a=>a.domain))];
    diagnosis = authenticated.length
      ? "The receiver authenticated " + authenticated.join(" and ") + ". None of the passing identities aligned with " + example.header_from + "."
      : "The receiver recorded no passing SPF or DKIM identity for this row.";
  }
  el("diagnosis").textContent = diagnosis;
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
    const label = make("span",s.label);
    label.append(make("small", n(s.volume) + " reported"));
    const count = make("span", n(s.failed) + " failed", s.failed ? "row-count loss" : "row-count");
    button.append(label, count);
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
  const itsRows = policy.rows.filter(r=>r.source_id===selected.id);
  const attestation = itsRows.find(row => row.approval);
  el("classification").textContent=attestation ? "Owner record " + attestation.approval + " ↗" : "Check sender inventory ↗";
  el("classification").href = "fixtures/inventory.json";
  el("approval-state").textContent=approved ? "Owner-approved stream" : "No matching owner record";
  let outcome = n(selected.failed) + " of " + n(selected.volume) + " reported messages failed DMARC.";
  if (!selected.failed) outcome = "All " + n(selected.volume) + " reported messages passed DMARC.";
  el("decision").textContent = outcome + (approved ? "" : " The aggregate report alone cannot establish who sent them.");
  el("spf").textContent=n(selected.spf_aligned);
  el("dkim").textContent=n(selected.dkim_aligned);
  el("total-source").textContent=n(selected.volume);
  inspectSample(itsRows);
  records(policy,selected);
}

function render() {
  const stage = report.scenarios.find(s => s.id === stageKey);
  const policy = stage.policies.find(p => p.id === policyKey);
  const period = policy.days.map(d=>d.day);
  el("period").textContent="Synthetic reports · " + period[0] + " to " + period[period.length-1];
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
