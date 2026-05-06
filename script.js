const storageKeys = {
  code: "luaushield_last_code",
  report: "luaushield_last_report"
};

const severityWeight = {
  Low: 6,
  Medium: 12,
  High: 21,
  Critical: 32
};

const codeInput = document.getElementById("code-input");
const warning = document.getElementById("input-warning");
const resultsContainer = document.getElementById("results");
const checklistContainer = document.getElementById("checklist");
const notesContainer = document.getElementById("analysis-notes");

let rules = [];
let lastReportText = "";

function lineContains(line, regex) {
  return regex.test(line);
}

function pushHit(store, key, lineNo, text) {
  if (!store[key]) {
    store[key] = [];
  }
  if (store[key].length < 8) {
    store[key].push({ line: lineNo + 1, text: text.trim().slice(0, 180) });
  }
}

function extractSignals(source) {
  const lines = source.split(/\r?\n/);
  const rawLower = source.toLowerCase();
  const lineHits = {};

  const declared = new Map();
  const usage = new Map();

  let features = {
    lineCount: lines.length,
    moduleRequireCount: 0,
    usesLoadstring: false,
    usesGetfenv: false,
    usesSetfenv: false,
    usesGlobalIndexing: false,
    indirectLoadstringCall: false,
    hasNumericRequire: false,
    usesPcall: false,
    usesDataStore: false,
    usesSetAsync: false,
    usesUpdateAsync: false,
    usesDataStoreWrite: false,
    hasRetryPattern: false,
    hasRemoteServerHandlers: false,
    hasClientRemoteCall: false,
    hasFireServerLoopPattern: false,
    hasVeryLowWaitAndRemoteCall: false,
    hasAbnormalRemoteArgs: false,
    hasClientTrustEconomyPattern: false,
    hasClientCriticalValueMutation: false,
    hasClientKickPattern: false,
    hasWhileTrueLoop: false,
    hasRepeatWithoutWait: false,
    largestNumericLoopRange: 0,
    maxLoopDepth: 0,
    hasInstanceNewInLoop: false,
    hasGetDescendantsInLoop: false,
    hasCooldownPattern: false,
    hasDistanceCheckPattern: false,
    remoteValidatedRatio: 1,
    hasDynamicOrObfuscatedExecution: false,
    obfuscationScore: 0,
    unusedVariableCount: 0
  };

  let loopDepth = 0;
  const loopLineIndices = [];
  const remoteHandlerIndices = [];
  const remoteClientCallIndices = [];

  let inRepeat = false;
  let repeatStart = -1;
  const repeatBlocks = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const l = line.toLowerCase();

    const decl = /\blocal\s+([a-zA-Z_][a-zA-Z0-9_]*)/.exec(line);
    if (decl) {
      declared.set(decl[1], i + 1);
      if (!usage.has(decl[1])) usage.set(decl[1], 0);
    }

    const idMatches = line.match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g) || [];
    idMatches.forEach((id) => {
      if (usage.has(id)) usage.set(id, (usage.get(id) || 0) + 1);
    });

    if (lineContains(l, /\bloadstring\b/)) {
      features.usesLoadstring = true;
      pushHit(lineHits, "usesLoadstring", i, line);
    }
    if (lineContains(l, /\bgetfenv\b/)) {
      features.usesGetfenv = true;
      pushHit(lineHits, "usesGetfenv", i, line);
    }
    if (lineContains(l, /\bsetfenv\b/)) {
      features.usesSetfenv = true;
      pushHit(lineHits, "usesSetfenv", i, line);
    }
    if (lineContains(l, /_g\s*\[/)) {
      features.usesGlobalIndexing = true;
      features.obfuscationScore += 1;
      pushHit(lineHits, "usesGlobalIndexing", i, line);
    }
    if (lineContains(l, /load\s*\.\.\s*string|_g\s*\[\s*["']loadstring["']\s*\]/)) {
      features.indirectLoadstringCall = true;
      features.obfuscationScore += 2;
      pushHit(lineHits, "indirectLoadstringCall", i, line);
    }
    if (lineContains(l, /string\.char\s*\(|string\.byte\s*\(|bit32\.|utf8\./)) {
      features.obfuscationScore += 1;
      pushHit(lineHits, "obfuscationScore", i, line);
    }
    if (lineContains(line, /["'][^"']+["']\s*\.\.\s*["'][^"']+["']/)) {
      features.obfuscationScore += 1;
      pushHit(lineHits, "obfuscationScore", i, line);
    }

    if (lineContains(l, /require\s*\(\s*\d+\s*\)/)) {
      features.hasNumericRequire = true;
      pushHit(lineHits, "hasNumericRequire", i, line);
    }
    if (lineContains(l, /require\s*\(/)) features.moduleRequireCount += 1;

    if (lineContains(l, /pcall\s*\(/)) features.usesPcall = true;
    if (lineContains(l, /getdatastore\s*\(/)) features.usesDataStore = true;
    if (lineContains(l, /setasync\s*\(/)) {
      features.usesSetAsync = true;
      features.usesDataStoreWrite = true;
    }
    if (lineContains(l, /updateasync\s*\(/)) {
      features.usesUpdateAsync = true;
      features.usesDataStoreWrite = true;
    }
    if (lineContains(l, /retry|attempt|backoff|for\s+\w+\s*=\s*1\s*,\s*[2-9]/)) features.hasRetryPattern = true;

    if (lineContains(l, /onserverevent\s*:\s*connect\s*\(/) || lineContains(l, /onserverinvoke\s*=\s*function/)) {
      features.hasRemoteServerHandlers = true;
      remoteHandlerIndices.push(i);
      pushHit(lineHits, "hasRemoteServerHandlers", i, line);
    }

    if (lineContains(l, /:fireserver\s*\(|:invokeserver\s*\(/)) {
      features.hasClientRemoteCall = true;
      remoteClientCallIndices.push(i);
      pushHit(lineHits, "hasClientRemoteCall", i, line);
      if (lineContains(l, /999999|1000000|999999999|1e%d+/) || lineContains(l, /\(\s*\d{7,}/)) {
        features.hasAbnormalRemoteArgs = true;
        pushHit(lineHits, "hasAbnormalRemoteArgs", i, line);
      }
    }

    if (lineContains(l, /localplayer/) && lineContains(l, /leaderstats|inventory|coins|money|\.value\s*=/)) {
      features.hasClientCriticalValueMutation = true;
      pushHit(lineHits, "hasClientCriticalValueMutation", i, line);
    }

    if (lineContains(l, /(leaderstats|coins|money|inventory)[\w\s\._\[\]"']*=\s*(arg|amount|price|value|payload|data|\w+\[\d+\])/) ||
      lineContains(l, /onserverevent[\s\S]*(leaderstats|coins|money|inventory)[\s\S]*=/)) {
      features.hasClientTrustEconomyPattern = true;
      pushHit(lineHits, "hasClientTrustEconomyPattern", i, line);
    }

    if (lineContains(l, /(onclientevent|fireserver|onserverevent|invokeserver)[\s\S]*(kick\s*\(|ban)/)) {
      features.hasClientKickPattern = true;
      pushHit(lineHits, "hasClientKickPattern", i, line);
    }

    if (lineContains(l, /\bwhile\s+true\s+do\b/)) {
      features.hasWhileTrueLoop = true;
      loopLineIndices.push(i);
    }

    const loopRange = /\bfor\s+\w+\s*=\s*(\d+)\s*,\s*(\d+)/.exec(l);
    if (loopRange) {
      const a = Number(loopRange[1]);
      const b = Number(loopRange[2]);
      if (!Number.isNaN(a) && !Number.isNaN(b)) {
        const size = Math.abs(b - a);
        if (size > features.largestNumericLoopRange) features.largestNumericLoopRange = size;
      }
      loopDepth += 1;
      loopLineIndices.push(i);
      if (loopDepth > features.maxLoopDepth) features.maxLoopDepth = loopDepth;
    }

    if (lineContains(l, /\bwhile\b.+\bdo\b/)) {
      loopDepth += 1;
      loopLineIndices.push(i);
      if (loopDepth > features.maxLoopDepth) features.maxLoopDepth = loopDepth;
    }

    if (lineContains(l, /^\s*repeat\b/)) {
      inRepeat = true;
      repeatStart = i;
      loopDepth += 1;
      if (loopDepth > features.maxLoopDepth) features.maxLoopDepth = loopDepth;
    }

    if (lineContains(l, /^\s*until\b/)) {
      if (inRepeat) repeatBlocks.push([repeatStart, i]);
      inRepeat = false;
      repeatStart = -1;
      loopDepth = Math.max(0, loopDepth - 1);
    }

    if (lineContains(l, /^\s*end\b/)) {
      loopDepth = Math.max(0, loopDepth - 1);
    }

    if (lineContains(l, /instance\.new\s*\(/)) {
      const nearLoop = loopLineIndices.some((idx) => i - idx >= 0 && i - idx <= 8);
      if (nearLoop) {
        features.hasInstanceNewInLoop = true;
        pushHit(lineHits, "hasInstanceNewInLoop", i, line);
      }
    }

    if (lineContains(l, /getdescendants\s*\(/)) {
      const nearLoop = loopLineIndices.some((idx) => i - idx >= 0 && i - idx <= 8);
      if (nearLoop) {
        features.hasGetDescendantsInLoop = true;
        pushHit(lineHits, "hasGetDescendantsInLoop", i, line);
      }
    }

    if (lineContains(l, /cooldown|debounce|os\.clock\(|tick\(|time\(/)) features.hasCooldownPattern = true;
    if (lineContains(l, /magnitude|distancefromcharacter|\(.*position\s*-\s*.*position\)/)) features.hasDistanceCheckPattern = true;
  }

  repeatBlocks.forEach(([start, end]) => {
    const block = lines.slice(start, end + 1).join("\n").toLowerCase();
    if (!/task\.wait\s*\(|wait\s*\(/.test(block)) {
      features.hasRepeatWithoutWait = true;
      pushHit(lineHits, "hasRepeatWithoutWait", start, lines[start]);
    }
  });

  if ((rawLower.match(/(?:task\.wait|wait)\s*\(\s*0?\.0*\d+\s*\)/g) || []).length > 0 && remoteClientCallIndices.length > 0) {
    features.hasVeryLowWaitAndRemoteCall = true;
  }

  if (remoteClientCallIndices.some((callLine) => loopLineIndices.some((loopLine) => callLine >= loopLine && callLine - loopLine <= 12))) {
    features.hasFireServerLoopPattern = true;
  }

  let validated = 0;
  for (let i = 0; i < remoteHandlerIndices.length; i += 1) {
    const s = remoteHandlerIndices[i];
    const e = Math.min(lines.length - 1, s + 30);
    const block = lines.slice(s, e + 1).join("\n").toLowerCase();
    const typeChecks = (block.match(/typeof\s*\(|type\s*\(/g) || []).length;
    const sanityChecks = (block.match(/if\s+not|<=|>=|~=|==|<\s*0|>\s*\d+/g) || []).length;
    if (typeChecks > 0 && sanityChecks > 0) validated += 1;
  }
  features.remoteValidatedRatio = remoteHandlerIndices.length === 0 ? 1 : validated / remoteHandlerIndices.length;

  features.hasDynamicOrObfuscatedExecution =
    features.usesLoadstring ||
    features.indirectLoadstringCall ||
    features.usesGlobalIndexing ||
    features.usesGetfenv ||
    features.usesSetfenv ||
    features.obfuscationScore >= 2;

  let unused = 0;
  declared.forEach((lineNo, name) => {
    const count = usage.get(name) || 0;
    if (count <= 1 && !name.startsWith("_")) {
      unused += 1;
      pushHit(lineHits, "unusedVariableCount", lineNo - 1, `local ${name}`);
    }
  });
  features.unusedVariableCount = unused;

  return { features, lineHits };
}

function checkThreshold(value, cond) {
  if (typeof cond.gte === "number" && !(value >= cond.gte)) return false;
  if (typeof cond.gt === "number" && !(value > cond.gt)) return false;
  if (typeof cond.lte === "number" && !(value <= cond.lte)) return false;
  if (typeof cond.lt === "number" && !(value < cond.lt)) return false;
  return true;
}

function evaluateRule(rule, features) {
  const logic = rule.logic || {};
  const all = logic.all || [];
  const any = logic.any || [];
  const none = logic.none || [];
  const thresholds = logic.thresholds || [];

  const allPass = all.every((k) => Boolean(features[k]));
  const anyPass = any.length === 0 ? true : any.some((k) => Boolean(features[k]));
  const nonePass = none.every((k) => !Boolean(features[k]));
  const thresholdPass = thresholds.every((t) => checkThreshold(features[t.key], t));

  const hit = allPass && anyPass && nonePass && thresholdPass;
  if (!hit) return { hit: false, matchedSignals: [] };

  const matchedSignals = [];
  all.forEach((k) => { if (features[k]) matchedSignals.push(k); });
  any.forEach((k) => { if (features[k]) matchedSignals.push(k); });
  thresholds.forEach((t) => {
    if (checkThreshold(features[t.key], t)) matchedSignals.push(`${t.key}:${features[t.key]}`);
  });

  return { hit: true, matchedSignals: Array.from(new Set(matchedSignals)) };
}

function collectEvidence(signals, lineHits) {
  const evidence = [];
  signals.forEach((sig) => {
    const key = sig.split(":")[0];
    const hits = lineHits[key] || [];
    for (let i = 0; i < hits.length && evidence.length < 5; i += 1) {
      evidence.push(hits[i]);
    }
  });
  return evidence;
}

function computeConfidence(ruleId, features, matchedSignals) {
  if (ruleId === "obfuscated-dynamic-exec-chain") {
    if (features.usesLoadstring || features.indirectLoadstringCall) return 0.98;
    if (features.usesGlobalIndexing && features.obfuscationScore >= 3) return 0.9;
    return 0.78;
  }
  if (ruleId === "remote-client-abuse") {
    if (features.hasAbnormalRemoteArgs && features.hasFireServerLoopPattern) return 0.96;
    if (features.hasAbnormalRemoteArgs || features.hasVeryLowWaitAndRemoteCall) return 0.9;
    return 0.86;
  }
  if (ruleId === "server-remote-validation-gap") {
    return features.remoteValidatedRatio < 0.45 ? 0.92 : 0.85;
  }
  if (ruleId === "client-trust-economy") return 0.95;
  if (ruleId === "localplayer-critical-mutation") return 0.9;
  if (ruleId === "client-triggered-punishment") return 0.88;
  if (ruleId === "huge-loop-range") return 0.9;
  if (ruleId === "unused-vars") return Math.min(0.9, 0.7 + features.unusedVariableCount * 0.03);

  const coverage = Math.min(1, matchedSignals.length / 3);
  return 0.72 + coverage * 0.2;
}

function runRuleEngine(features, lineHits) {
  const issues = [];
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    const result = evaluateRule(rule, features);
    if (!result.hit) continue;
    const confidence = computeConfidence(rule.id, features, result.matchedSignals);
    issues.push({
      ...rule,
      confidence,
      matchedSignals: result.matchedSignals,
      evidence: collectEvidence(result.matchedSignals, lineHits)
    });
  }
  return issues;
}

function summarize(issues) {
  const counts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  let penalty = 0;
  const clusterCounts = {};

  issues.forEach((issue) => {
    counts[issue.severity] += 1;
    clusterCounts[issue.cluster] = (clusterCounts[issue.cluster] || 0) + 1;
    const base = severityWeight[issue.severity] || 0;
    penalty += base * (0.7 + issue.confidence * 0.6);
  });

  Object.keys(clusterCounts).forEach((cluster) => {
    if (clusterCounts[cluster] > 1) penalty += 4 + clusterCounts[cluster];
  });

  if (counts.Critical >= 2) penalty += 12;
  if (counts.High >= 3) penalty += 8;

  const score = Math.max(0, Math.round(100 - penalty));

  let level = "Low";
  if (counts.Critical > 0 || score <= 32) level = "Critical";
  else if (counts.High >= 2 || score <= 55) level = "High";
  else if (counts.Medium >= 2 || score <= 78) level = "Medium";

  return { counts, score, level };
}

function severityClass(severity) {
  if (severity === "Critical") return "sev-critical";
  if (severity === "High") return "sev-high";
  if (severity === "Medium") return "sev-medium";
  return "sev-low";
}

function renderSummary(summary, issues) {
  document.getElementById("score-value").textContent = `${summary.score}/100`;
  document.getElementById("security-level").textContent = summary.level;
  document.getElementById("issue-count").textContent = String(issues.length);
  document.getElementById("severity-mix").textContent = `L:${summary.counts.Low} M:${summary.counts.Medium} H:${summary.counts.High} C:${summary.counts.Critical}`;
  document.getElementById("score-meter").style.width = `${summary.score}%`;
}

function renderResults(issues) {
  resultsContainer.innerHTML = "";
  if (!issues.length) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">No major risk clusters detected. Keep manual review and runtime testing in your pipeline.</p></article>`;
    return;
  }

  const grouped = issues.reduce((acc, issue) => {
    const key = issue.cluster || issue.category;
    if (!acc[key]) acc[key] = [];
    acc[key].push(issue);
    return acc;
  }, {});

  Object.keys(grouped).forEach((cluster) => {
    const section = document.createElement("section");
    section.className = "category-group";
    section.innerHTML = `<h3 class="category-title">${cluster} (${grouped[cluster].length})</h3>`;

    grouped[cluster].sort((a, b) => {
      const order = { Critical: 4, High: 3, Medium: 2, Low: 1 };
      return (order[b.severity] || 0) - (order[a.severity] || 0);
    });

    grouped[cluster].forEach((issue) => {
      const evidenceText = issue.evidence.length
        ? issue.evidence.map((ev) => `L${ev.line}: ${ev.text}`).join(" | ")
        : "No line evidence captured";

      const card = document.createElement("article");
      card.className = "issue-card";
      card.innerHTML = `
        <div class="issue-head">
          <h4 class="issue-title">${issue.title}</h4>
          <span class="severity-pill ${severityClass(issue.severity)}">${issue.severity}</span>
        </div>
        <p class="issue-meta">${issue.category} | Confidence: ${Math.round(issue.confidence * 100)}%</p>
        <p class="issue-text">${issue.description}</p>
        <p class="issue-text"><strong>Suggestion:</strong> ${issue.suggestion}</p>
        <p class="issue-meta">Evidence: ${evidenceText}</p>
      `;
      section.appendChild(card);
    });

    resultsContainer.appendChild(section);
  });
}

function renderChecklist(features, issues) {
  const has = (id) => issues.some((x) => x.id === id);
  const items = [
    { label: "Remote client calls look controlled", ok: !has("remote-client-abuse") },
    { label: "Server handlers show validation coverage", ok: !has("server-remote-validation-gap") },
    { label: "No dynamic/obfuscated execution chain", ok: !has("obfuscated-dynamic-exec-chain") },
    { label: "No obvious client-trusted economy mutation", ok: !has("client-trust-economy") },
    { label: "Loop workload looks manageable", ok: !has("hot-infinite-loop") && !has("huge-loop-range") },
    { label: "Persistence safety baseline present", ok: !has("datastore-no-pcall") }
  ];

  checklistContainer.innerHTML = "";
  items.forEach((item) => {
    const li = document.createElement("li");
    li.className = "check-item";
    li.innerHTML = `<span class="${item.ok ? "ok" : "warn"}">${item.ok ? "[OK]" : "[Needs Review]"}</span> ${item.label}`;
    checklistContainer.appendChild(li);
  });
}

function renderNotes(features) {
  const notes = [
    `Lines parsed: ${features.lineCount}`,
    `Remote server validation ratio: ${Math.round(features.remoteValidatedRatio * 100)}%`,
    `Largest numeric loop range: ${features.largestNumericLoopRange.toLocaleString()}`,
    `Obfuscation score: ${features.obfuscationScore}`,
    `Unused locals detected: ${features.unusedVariableCount}`
  ];

  notesContainer.innerHTML = "";
  notes.forEach((note) => {
    const el = document.createElement("div");
    el.className = "note-item";
    el.textContent = note;
    notesContainer.appendChild(el);
  });
}

function buildTextReport(summary, issues) {
  const lines = [
    "LuauShield Report",
    `Score: ${summary.score}/100`,
    `Security Level: ${summary.level}`,
    `Issues Found: ${issues.length}`,
    `Severity Mix: L:${summary.counts.Low} M:${summary.counts.Medium} H:${summary.counts.High} C:${summary.counts.Critical}`,
    ""
  ];

  issues.forEach((issue) => {
    lines.push(`[${issue.severity}] ${issue.title}`);
    lines.push(`Cluster: ${issue.cluster}`);
    lines.push(`Confidence: ${Math.round(issue.confidence * 100)}%`);
    lines.push(`Suggestion: ${issue.suggestion}`);
    lines.push("");
  });

  return lines.join("\n");
}

function clearUI() {
  codeInput.value = "";
  warning.classList.add("hidden");
  resultsContainer.innerHTML = "";
  checklistContainer.innerHTML = "";
  notesContainer.innerHTML = "";
  document.getElementById("score-value").textContent = "--";
  document.getElementById("security-level").textContent = "--";
  document.getElementById("issue-count").textContent = "0";
  document.getElementById("severity-mix").textContent = "L:0 M:0 H:0 C:0";
  document.getElementById("score-meter").style.width = "0%";
  document.getElementById("scan-meta").textContent = "Ready";
  lastReportText = "";
  localStorage.setItem(storageKeys.code, "");
  localStorage.setItem(storageKeys.report, "");
}

function runScan() {
  const code = codeInput.value;
  if (!code.trim()) {
    warning.classList.remove("hidden");
    return;
  }

  warning.classList.add("hidden");
  const start = performance.now();
  const extracted = extractSignals(code);
  const issues = runRuleEngine(extracted.features, extracted.lineHits);
  const summary = summarize(issues);

  renderSummary(summary, issues);
  renderResults(issues);
  renderChecklist(extracted.features, issues);
  renderNotes(extracted.features);

  const report = buildTextReport(summary, issues);
  lastReportText = report;
  localStorage.setItem(storageKeys.code, code);
  localStorage.setItem(storageKeys.report, report);

  const ms = Math.round((performance.now() - start) * 100) / 100;
  document.getElementById("scan-meta").textContent = `Scanned in ${ms}ms`;
}

async function copyReport() {
  const report = lastReportText || localStorage.getItem(storageKeys.report) || "No report generated yet.";
  try {
    await navigator.clipboard.writeText(report);
    document.getElementById("scan-meta").textContent = "Report copied";
  } catch {
    document.getElementById("scan-meta").textContent = "Copy failed";
  }
}

async function loadRules() {
  const response = await fetch("rules.json");
  if (!response.ok) throw new Error("Could not load rules.json");
  const parsed = await response.json();
  if (!Array.isArray(parsed)) throw new Error("rules.json format is invalid");
  rules = parsed;
}

function bindEvents() {
  document.getElementById("scan-btn").addEventListener("click", runScan);
  document.getElementById("clear-btn").addEventListener("click", clearUI);
  document.getElementById("copy-btn").addEventListener("click", copyReport);
  codeInput.addEventListener("input", () => localStorage.setItem(storageKeys.code, codeInput.value));
}

async function bootstrap() {
  try {
    await loadRules();
    const saved = localStorage.getItem(storageKeys.code);
    if (saved) codeInput.value = saved;
    bindEvents();
    if (codeInput.value.trim()) runScan();
  } catch (error) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">${error.message}</p></article>`;
  }
}

bootstrap();
