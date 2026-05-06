const storageKeys = {
  code: "luaushield_last_code",
  report: "luaushield_last_report"
};

const severityWeight = {
  Low: 5,
  Medium: 10,
  High: 17,
  Critical: 26
};

const codeInput = document.getElementById("code-input");
const warning = document.getElementById("input-warning");
const resultsContainer = document.getElementById("results");
const checklistContainer = document.getElementById("checklist");
const notesContainer = document.getElementById("analysis-notes");

let rules = [];
let lastReportText = "";
let lastSummary = null;

function loadSavedState() {
  const savedCode = localStorage.getItem(storageKeys.code);
  if (savedCode) {
    codeInput.value = savedCode;
  }
}

function lineContains(line, regex) {
  return regex.test(line);
}

function extractSignals(source) {
  const lines = source.split(/\r?\n/);
  const lineCount = lines.length;
  const rawLower = source.toLowerCase();

  const lineHits = {};
  const pushHit = (key, lineNo, text) => {
    if (!lineHits[key]) {
      lineHits[key] = [];
    }
    if (lineHits[key].length < 6) {
      lineHits[key].push({ line: lineNo + 1, text: text.trim().slice(0, 160) });
    }
  };

  let usesLoadstring = false;
  let usesGetfenv = false;
  let usesSetfenv = false;
  let usesGlobalIndexing = false;
  let indirectLoadstringCall = false;
  let hasNumericRequire = false;
  let usesPcall = false;
  let usesDataStore = false;
  let usesSetAsync = false;
  let usesUpdateAsync = false;
  let usesDataStoreWrite = false;
  let hasRetryPattern = false;
  let hasPlayerDataAssignment = false;
  let hasRemoteServerHandlers = false;
  let hasFireServerLoopPattern = false;
  let hasVeryLowWaitAndFireServer = false;
  let hasClientTrustEconomyPattern = false;
  let hasClientKickPattern = false;
  let hasWhileTrueLoop = false;
  let hasRepeatWithoutWait = false;
  let hasInstanceNewInLoop = false;
  let hasGetDescendantsInLoop = false;
  let hasConnections = false;
  let hasDisconnectFlow = false;
  let hasCooldownPattern = false;
  let hasDistanceCheckPattern = false;
  let hasHardcodedUserIdCheck = false;

  let moduleRequireCount = 0;
  let obfuscationScore = 0;
  let maxLoopDepth = 0;
  let loopDepth = 0;

  const remoteHandlerIndices = [];
  const fireServerIndices = [];
  const loopLineIndices = [];
  const repeatBlocks = [];

  let inRepeat = false;
  let repeatStart = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const l = line.toLowerCase();

    if (lineContains(l, /\bloadstring\b/)) {
      usesLoadstring = true;
      pushHit("usesLoadstring", i, line);
    }
    if (lineContains(l, /\bgetfenv\b/)) {
      usesGetfenv = true;
      pushHit("usesGetfenv", i, line);
    }
    if (lineContains(l, /\bsetfenv\b/)) {
      usesSetfenv = true;
      pushHit("usesSetfenv", i, line);
    }
    if (lineContains(l, /_g\s*\[/)) {
      usesGlobalIndexing = true;
      obfuscationScore += 1;
      pushHit("usesGlobalIndexing", i, line);
    }
    if (lineContains(l, /load\s*\.\.\s*string|_g\s*\[\s*["']loadstring["']\s*\]/)) {
      indirectLoadstringCall = true;
      obfuscationScore += 2;
      pushHit("indirectLoadstringCall", i, line);
    }
    if (lineContains(l, /string\.char\s*\(/)) {
      obfuscationScore += 1;
      pushHit("obfuscationScore", i, line);
    }
    if (lineContains(l, /\b(bit32|utf8)\b.*\b(bxor|char)\b/)) {
      obfuscationScore += 1;
      pushHit("obfuscationScore", i, line);
    }
    if (lineContains(line, /["'][^"']+["']\s*\.\.\s*["'][^"']+["']/)) {
      obfuscationScore += 1;
      pushHit("obfuscationScore", i, line);
    }

    if (lineContains(l, /require\s*\(\s*\d+\s*\)/)) {
      hasNumericRequire = true;
      pushHit("hasNumericRequire", i, line);
    }
    if (lineContains(l, /require\s*\(/)) {
      moduleRequireCount += 1;
    }

    if (lineContains(l, /pcall\s*\(/)) {
      usesPcall = true;
      pushHit("usesPcall", i, line);
    }

    if (lineContains(l, /getdatastore\s*\(/)) {
      usesDataStore = true;
      pushHit("usesDataStore", i, line);
    }
    if (lineContains(l, /setasync\s*\(/)) {
      usesSetAsync = true;
      usesDataStoreWrite = true;
      pushHit("usesSetAsync", i, line);
    }
    if (lineContains(l, /updateasync\s*\(/)) {
      usesUpdateAsync = true;
      usesDataStoreWrite = true;
      pushHit("usesUpdateAsync", i, line);
    }

    if (lineContains(l, /retry|attempt|backoff|for\s+\w+\s*=\s*1\s*,\s*[2-9]/)) {
      hasRetryPattern = true;
      pushHit("hasRetryPattern", i, line);
    }

    if (lineContains(l, /playerdata\s*=|data\s*=\s*\{/)) {
      hasPlayerDataAssignment = true;
      pushHit("hasPlayerDataAssignment", i, line);
    }

    if (lineContains(l, /onserverevent\s*:\s*connect\s*\(/)) {
      hasRemoteServerHandlers = true;
      remoteHandlerIndices.push(i);
      pushHit("hasRemoteServerHandlers", i, line);
    }

    if (lineContains(l, /fireserver\s*\(/)) {
      fireServerIndices.push(i);
      pushHit("hasFireServerLoopPattern", i, line);
    }

    if (lineContains(l, /\bwhile\s+true\s+do\b/)) {
      hasWhileTrueLoop = true;
      loopLineIndices.push(i);
      pushHit("hasWhileTrueLoop", i, line);
    }
    if (lineContains(l, /^\s*repeat\b/)) {
      inRepeat = true;
      repeatStart = i;
      loopDepth += 1;
      maxLoopDepth = Math.max(maxLoopDepth, loopDepth);
    }
    if (lineContains(l, /\bfor\b.+\bdo\b|\bwhile\b.+\bdo\b/)) {
      loopDepth += 1;
      loopLineIndices.push(i);
      maxLoopDepth = Math.max(maxLoopDepth, loopDepth);
    }
    if (lineContains(l, /^\s*until\b/)) {
      if (inRepeat) {
        repeatBlocks.push([repeatStart, i]);
      }
      inRepeat = false;
      repeatStart = -1;
      loopDepth = Math.max(0, loopDepth - 1);
    }
    if (lineContains(l, /^\s*end\b/)) {
      loopDepth = Math.max(0, loopDepth - 1);
    }

    if (lineContains(l, /instance\.new\s*\(/)) {
      const inLoopNearby = loopLineIndices.some((idx) => i - idx >= 0 && i - idx <= 8);
      if (inLoopNearby) {
        hasInstanceNewInLoop = true;
        pushHit("hasInstanceNewInLoop", i, line);
      }
    }

    if (lineContains(l, /getdescendants\s*\(/)) {
      const inLoopNearby = loopLineIndices.some((idx) => i - idx >= 0 && i - idx <= 8);
      if (inLoopNearby) {
        hasGetDescendantsInLoop = true;
        pushHit("hasGetDescendantsInLoop", i, line);
      }
    }

    if (lineContains(l, /:connect\s*\(/)) {
      hasConnections = true;
      pushHit("hasConnections", i, line);
    }
    if (lineContains(l, /:disconnect\s*\(|\bdisconnect\s*\(/) || lineContains(l, /maid|janitor|trove/)) {
      hasDisconnectFlow = true;
      pushHit("hasDisconnectFlow", i, line);
    }

    if (lineContains(l, /cooldown|debounce|os\.clock\(|tick\(|time\(/)) {
      hasCooldownPattern = true;
      pushHit("hasCooldownPattern", i, line);
    }

    if (lineContains(l, /magnitude|distancefromcharacter|\(.*position\s*-\s*.*position\)/)) {
      hasDistanceCheckPattern = true;
      pushHit("hasDistanceCheckPattern", i, line);
    }

    if (lineContains(l, /userid\s*(==|~=)\s*\d+/)) {
      hasHardcodedUserIdCheck = true;
      pushHit("hasHardcodedUserIdCheck", i, line);
    }

    if (lineContains(l, /(coins|money|leaderstats|inventory).*=.*(arg|amount|price|value|data|payload)/) ||
      lineContains(l, /onserverevent[\s\S]*(coins|money|leaderstats|inventory)[\s\S]*=/)) {
      hasClientTrustEconomyPattern = true;
      pushHit("hasClientTrustEconomyPattern", i, line);
    }

    if (lineContains(l, /(onclientevent|fireserver|onserverevent)[\s\S]*(kick\s*\(|ban)/) || lineContains(l, /kick\s*\(.*arg/)) {
      hasClientKickPattern = true;
      pushHit("hasClientKickPattern", i, line);
    }
  }

  repeatBlocks.forEach(([start, end]) => {
    const block = lines.slice(start, end + 1).join("\n").toLowerCase();
    if (!/task\.wait\s*\(|wait\s*\(/.test(block)) {
      hasRepeatWithoutWait = true;
      pushHit("hasRepeatWithoutWait", start, lines[start]);
    }
  });

  const lowWaitMatches = rawLower.match(/(?:task\.wait|wait)\s*\(\s*0?\.0*\d+\s*\)/g) || [];
  if (lowWaitMatches.length > 0) {
    const hasFire = fireServerIndices.length > 0;
    if (hasFire) {
      hasVeryLowWaitAndFireServer = true;
      pushHit("hasVeryLowWaitAndFireServer", fireServerIndices[0], lines[fireServerIndices[0]]);
    }
  }

  for (let i = 0; i < fireServerIndices.length; i += 1) {
    const lineIdx = fireServerIndices[i];
    const nearLoop = loopLineIndices.some((loopIdx) => lineIdx - loopIdx >= 0 && lineIdx - loopIdx <= 12);
    if (nearLoop) {
      hasFireServerLoopPattern = true;
      break;
    }
  }

  let remoteValidated = 0;
  for (let i = 0; i < remoteHandlerIndices.length; i += 1) {
    const start = remoteHandlerIndices[i];
    const end = Math.min(lines.length - 1, start + 28);
    const block = lines.slice(start, end + 1).join("\n").toLowerCase();
    const hasType = /typeof\s*\(|type\s*\(/.test(block);
    const hasBounds = /if\s+not|<=|>=|~=|==|<\s*0|>\s*\d+/.test(block);
    if (hasType && hasBounds) {
      remoteValidated += 1;
    }
  }

  const remoteValidatedRatio = remoteHandlerIndices.length === 0 ? 1 : remoteValidated / remoteHandlerIndices.length;

  return {
    features: {
      lineCount,
      moduleRequireCount,
      usesLoadstring,
      usesGetfenv,
      usesSetfenv,
      usesGlobalIndexing,
      indirectLoadstringCall,
      obfuscationScore,
      hasNumericRequire,
      usesPcall,
      usesDataStore,
      usesSetAsync,
      usesUpdateAsync,
      usesDataStoreWrite,
      hasRetryPattern,
      hasPlayerDataAssignment,
      hasRemoteServerHandlers,
      remoteValidatedRatio,
      hasFireServerLoopPattern,
      hasVeryLowWaitAndFireServer,
      hasClientTrustEconomyPattern,
      hasClientKickPattern,
      hasWhileTrueLoop,
      hasRepeatWithoutWait,
      maxLoopDepth,
      hasInstanceNewInLoop,
      hasGetDescendantsInLoop,
      hasConnections,
      hasDisconnectFlow,
      hasCooldownPattern,
      hasDistanceCheckPattern,
      hasHardcodedUserIdCheck
    },
    lineHits
  };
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

  const allPass = all.every((key) => Boolean(features[key]));
  const anyPass = any.length === 0 ? true : any.some((key) => Boolean(features[key]));
  const nonePass = none.every((key) => !Boolean(features[key]));
  const thresholdPass = thresholds.every((cond) => checkThreshold(features[cond.key], cond));

  const matchedSignals = [];
  all.forEach((key) => {
    if (features[key]) matchedSignals.push(key);
  });
  any.forEach((key) => {
    if (features[key]) matchedSignals.push(key);
  });
  thresholds.forEach((cond) => {
    if (checkThreshold(features[cond.key], cond)) {
      matchedSignals.push(`${cond.key}:${features[cond.key]}`);
    }
  });

  const hit = allPass && anyPass && nonePass && thresholdPass;
  const signalCount = Math.max(1, all.length + Math.max(any.length, 1) + thresholds.length);
  const confidence = Math.min(1, matchedSignals.length / signalCount);

  return { hit, matchedSignals, confidence };
}

function collectEvidence(matchedSignals, lineHits) {
  const evidence = [];
  matchedSignals.forEach((signal) => {
    const key = signal.split(":")[0];
    if (lineHits[key]) {
      lineHits[key].forEach((entry) => {
        if (evidence.length < 4) {
          evidence.push(entry);
        }
      });
    }
  });
  return evidence;
}

function runRuleEngine(features, lineHits) {
  const issues = [];
  rules.forEach((rule) => {
    const result = evaluateRule(rule, features);
    if (!result.hit) return;
    issues.push({
      ...rule,
      confidence: result.confidence,
      matchedSignals: Array.from(new Set(result.matchedSignals)),
      evidence: collectEvidence(result.matchedSignals, lineHits)
    });
  });
  return issues;
}

function summarize(issues) {
  const counts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  let penalty = 0;

  issues.forEach((issue) => {
    counts[issue.severity] += 1;
    const base = severityWeight[issue.severity] || 0;
    penalty += base * (0.6 + issue.confidence * 0.4);
  });

  const saturation = issues.length > 12 ? Math.min(12, issues.length - 12) : 0;
  penalty += saturation * 1.3;

  const score = Math.max(0, Math.round(100 - penalty));

  let level = "Low";
  if (counts.Critical > 0 || score < 35) {
    level = "Critical";
  } else if (counts.High >= 2 || score < 58) {
    level = "High";
  } else if (counts.Medium >= 2 || score < 78) {
    level = "Medium";
  }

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
  document.getElementById("issue-count").textContent = `${issues.length}`;
  document.getElementById("severity-mix").textContent = `L:${summary.counts.Low} M:${summary.counts.Medium} H:${summary.counts.High} C:${summary.counts.Critical}`;
  document.getElementById("score-meter").style.width = `${summary.score}%`;
  document.getElementById("scan-meta").textContent = `Scanned ${new Date().toLocaleTimeString()}`;
}

function renderResults(issues) {
  resultsContainer.innerHTML = "";
  if (!issues.length) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">No high-confidence issues matched. Keep manual review and playtest validation in the loop.</p></article>`;
    return;
  }

  const grouped = issues.reduce((acc, issue) => {
    if (!acc[issue.category]) acc[issue.category] = [];
    acc[issue.category].push(issue);
    return acc;
  }, {});

  Object.keys(grouped).forEach((category) => {
    const wrap = document.createElement("section");
    wrap.className = "category-group";
    const title = document.createElement("h3");
    title.className = "category-title";
    title.textContent = `${category} (${grouped[category].length})`;
    wrap.appendChild(title);

    grouped[category].forEach((issue) => {
      const card = document.createElement("article");
      card.className = "issue-card";
      const evidenceText = issue.evidence.length
        ? issue.evidence.map((ev) => `L${ev.line}: ${ev.text}`).join(" | ")
        : "No direct line snippet captured";

      card.innerHTML = `
        <div class="issue-head">
          <h4 class="issue-title">${issue.title}</h4>
          <span class="severity-pill ${severityClass(issue.severity)}">${issue.severity}</span>
        </div>
        <p class="issue-meta">Signals: ${issue.matchedSignals.join(", ") || "n/a"} | Confidence: ${Math.round(issue.confidence * 100)}%</p>
        <p class="issue-text">${issue.description}</p>
        <p class="issue-text"><strong>Suggestion:</strong> ${issue.suggestion}</p>
        <p class="issue-meta">Evidence: ${evidenceText}</p>
      `;
      wrap.appendChild(card);
    });

    resultsContainer.appendChild(wrap);
  });
}

function renderChecklist(features, issues) {
  const has = (id) => issues.some((x) => x.id === id);
  const items = [
    { label: "DataStore calls seem protected", ok: !has("datastore-no-pcall") },
    { label: "Remote validation coverage looks acceptable", ok: !has("remote-no-sanity") },
    { label: "No dynamic execution signal found", ok: !has("unsafe-loadstring") && !has("numeric-require") },
    { label: "Loop structure looks controlled", ok: !has("hot-infinite-loop") && features.maxLoopDepth < 3 },
    { label: "Economy logic not obviously client-trusted", ok: !has("client-trust-economy") },
    { label: "Cooldown/debounce signal found", ok: features.hasCooldownPattern }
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
    `Remote handlers: ${features.hasRemoteServerHandlers ? "yes" : "no"} (validated ratio: ${Math.round(features.remoteValidatedRatio * 100)}%)`,
    `Loop depth peak: ${features.maxLoopDepth}`,
    `Obfuscation signal score: ${features.obfuscationScore}`,
    `Module requires detected: ${features.moduleRequireCount}`
  ];

  notesContainer.innerHTML = "";
  notes.forEach((text) => {
    const div = document.createElement("div");
    div.className = "note-item";
    div.textContent = text;
    notesContainer.appendChild(div);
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
    lines.push(`Category: ${issue.category}`);
    lines.push(`Confidence: ${Math.round(issue.confidence * 100)}%`);
    lines.push(`Suggestion: ${issue.suggestion}`);
    lines.push("");
  });

  if (!issues.length) {
    lines.push("No high-confidence issues matched the current rule set.");
  }

  return lines.join("\n");
}

function saveState(code, report) {
  localStorage.setItem(storageKeys.code, code);
  localStorage.setItem(storageKeys.report, report);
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
  lastSummary = null;
  saveState("", "");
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
  const elapsed = Math.round((performance.now() - start) * 100) / 100;

  renderSummary(summary, issues);
  renderResults(issues);
  renderChecklist(extracted.features, issues);
  renderNotes(extracted.features);

  const report = buildTextReport(summary, issues);
  lastReportText = report;
  lastSummary = summary;
  saveState(code, report);

  document.getElementById("scan-meta").textContent = `Scanned in ${elapsed}ms`;
}

async function copyReport() {
  const value = lastReportText || localStorage.getItem(storageKeys.report) || "No report generated yet.";
  try {
    await navigator.clipboard.writeText(value);
    document.getElementById("scan-meta").textContent = "Report copied";
  } catch {
    document.getElementById("scan-meta").textContent = "Copy failed";
  }
}

async function loadRules() {
  const response = await fetch("rules.json");
  if (!response.ok) {
    throw new Error("Could not load rules.json");
  }
  const data = await response.json();
  if (!Array.isArray(data)) {
    throw new Error("rules.json format is invalid");
  }
  rules = data;
}

function bindEvents() {
  document.getElementById("scan-btn").addEventListener("click", runScan);
  document.getElementById("clear-btn").addEventListener("click", clearUI);
  document.getElementById("copy-btn").addEventListener("click", copyReport);
  codeInput.addEventListener("input", () => {
    localStorage.setItem(storageKeys.code, codeInput.value);
  });
}

async function bootstrap() {
  try {
    await loadRules();
    loadSavedState();
    bindEvents();
    if (codeInput.value.trim()) {
      runScan();
    }
  } catch (error) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">${error.message}</p></article>`;
  }
}

bootstrap();
