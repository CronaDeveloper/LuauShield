const storageKeys = {
  code: "luaushield_last_code",
  report: "luaushield_last_report"
};

const severityWeight = {
  Low: 4,
  Medium: 8,
  High: 14,
  Critical: 22
};

let rules = [];
let lastReportText = "";

const codeInput = document.getElementById("code-input");
const warning = document.getElementById("input-warning");
const resultsContainer = document.getElementById("results");
const checklistContainer = document.getElementById("checklist");

function normalizeSource(source) {
  return source.toLowerCase();
}

function hasPattern(source, pattern) {
  try {
    const regex = new RegExp(pattern, "i");
    return regex.test(source);
  } catch {
    return source.includes(pattern.toLowerCase());
  }
}

function shouldFlagRule(rule, source, rawSource) {
  const matches = rule.patterns.filter((pattern) => hasPattern(source, pattern));
  if (!matches.length) {
    return null;
  }

  if (rule.id === "datastore-no-pcall") {
    if (/pcall\s*\(/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "save-no-retry") {
    if (/retry|attempt|for\s+\w+\s*=\s*1\s*,\s*\d+/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "missing-debounce") {
    if (/debounce|cooldown|os\.clock\(|tick\(|time\(/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "missing-distance-check") {
    if (/magnitude|distancefromcharacter|:distancefromcharacter|\(character\.primarypart\.position\s*-\s*/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "missing-type-checks") {
    if (/typeof\s*\(|type\s*\(/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "repeat-no-wait") {
    const repeatBlock = /repeat[\s\S]*until/i.exec(rawSource);
    if (repeatBlock && /(wait\s*\(|task\.wait\s*\()/i.test(repeatBlock[0])) {
      return null;
    }
  }

  if (rule.id === "tiny-wait") {
    const tinyWait = /(wait|task\.wait)\s*\(\s*0?\.0*([0-9]+)\s*\)/i.exec(rawSource);
    if (!tinyWait) {
      return null;
    }
    const fraction = Number(`0.${tinyWait[2]}`);
    if (Number.isNaN(fraction) || fraction > 0.02) {
      return null;
    }
  }

  if (rule.id === "connection-leak") {
    if (/disconnect\s*\(/i.test(rawSource) || /maid|janitor|trove/i.test(rawSource)) {
      return null;
    }
  }

  if (rule.id === "remote-no-validation") {
    const hasRemote = /onserverevent:connect/i.test(rawSource);
    const hasValidation = /typeof\s*\(|type\s*\(|if\s+not\s+/i.test(rawSource);
    if (!(hasRemote && !hasValidation)) {
      return null;
    }
  }

  if (rule.id === "client-trust-money") {
    const risky = /onserverevent:connect[\s\S]*(coins|money|leaderstats|inventory)[\s\S]*=/i.test(rawSource);
    if (!risky) {
      return null;
    }
  }

  if (rule.id === "client-ban-kick") {
    const risky = /(onclientevent|fireserver)[\s\S]*kick\s*\(/i.test(rawSource);
    if (!risky) {
      return null;
    }
  }

  if (rule.id === "client-only-anticheat") {
    const risky = /localscript[\s\S]*(kick\s*\(|ban)/i.test(rawSource) || /anti.?cheat|exploit/i.test(rawSource);
    if (!risky) {
      return null;
    }
  }

  if (rule.id === "long-script-no-modules") {
    const lineCount = rawSource.split("\n").length;
    const requires = (rawSource.match(/require\s*\(/gi) || []).length;
    if (!(lineCount > 220 && requires < 2)) {
      return null;
    }
  }

  return matches[0];
}

function scanCode(sourceCode) {
  const raw = sourceCode;
  const normalized = normalizeSource(sourceCode);
  const issues = [];

  rules.forEach((rule) => {
    const matchedPattern = shouldFlagRule(rule, normalized, raw);
    if (matchedPattern) {
      issues.push({ ...rule, matchedPattern });
    }
  });

  return issues;
}

function computeSummary(issues) {
  const counts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  let penalty = 0;

  issues.forEach((issue) => {
    counts[issue.severity] += 1;
    penalty += severityWeight[issue.severity] || 0;
  });

  const score = Math.max(0, 100 - penalty);
  let level = "Low";

  if (counts.Critical > 0 || score < 35) {
    level = "Critical";
  } else if (counts.High > 1 || score < 60) {
    level = "High";
  } else if (counts.Medium > 1 || score < 80) {
    level = "Medium";
  }

  return { counts, score, level };
}

function setSummary(summary, totalIssues) {
  document.getElementById("score-value").textContent = `${summary.score}/100`;
  document.getElementById("security-level").textContent = summary.level;
  document.getElementById("issue-count").textContent = String(totalIssues);
  document.getElementById("severity-mix").textContent = `L:${summary.counts.Low} M:${summary.counts.Medium} H:${summary.counts.High} C:${summary.counts.Critical}`;
}

function severityClass(severity) {
  if (severity === "Critical") return "sev-critical";
  if (severity === "High") return "sev-high";
  if (severity === "Medium") return "sev-medium";
  return "sev-low";
}

function renderResults(issues) {
  resultsContainer.innerHTML = "";

  if (!issues.length) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">No obvious issues matched these rules. Still review manually before shipping.</p></article>`;
    return;
  }

  issues.forEach((issue) => {
    const card = document.createElement("article");
    card.className = "issue-card";
    card.innerHTML = `
      <div class="issue-head">
        <h3 class="issue-title">${issue.title}</h3>
        <span class="severity-pill ${severityClass(issue.severity)}">${issue.severity}</span>
      </div>
      <p class="issue-meta">${issue.category} | Matched: ${issue.matchedPattern}</p>
      <p class="issue-text">${issue.description}</p>
      <p class="issue-text"><strong>Suggestion:</strong> ${issue.suggestion}</p>
    `;
    resultsContainer.appendChild(card);
  });
}

function buildChecklist(sourceCode, issues) {
  const lc = sourceCode.toLowerCase();
  const hasIssue = (id) => issues.some((item) => item.id === id);

  const checks = [
    {
      label: "DataStore protected with pcall",
      ok: !hasIssue("datastore-no-pcall")
    },
    {
      label: "RemoteEvents appear validated",
      ok: !hasIssue("remote-no-validation") && !hasIssue("missing-type-checks")
    },
    {
      label: "Dangerous dynamic code not found",
      ok: !hasIssue("unsafe-loadstring") && !hasIssue("environment-access") && !hasIssue("numeric-require")
    },
    {
      label: "Loops look safe",
      ok: !hasIssue("while-true-loop") && !hasIssue("repeat-no-wait") && !hasIssue("tiny-wait")
    },
    {
      label: "No obvious client trust issue found",
      ok: !hasIssue("client-trust-money") && !hasIssue("client-ban-kick")
    },
    {
      label: "Cooldown/debounce found",
      ok: /debounce|cooldown|os\.clock\(|tick\(|time\(/i.test(lc)
    }
  ];

  checklistContainer.innerHTML = "";

  checks.forEach((item) => {
    const li = document.createElement("li");
    li.className = "check-item";
    li.innerHTML = `<span class="${item.ok ? "ok" : "warn"}">${item.ok ? "[OK]" : "[Needs Review]"}</span> ${item.label}`;
    checklistContainer.appendChild(li);
  });
}

function buildTextReport(summary, issues) {
  const lines = [
    "LuauShield Report",
    `Score: ${summary.score}/100`,
    `Security Level: ${summary.level}`,
    `Issues Found: ${issues.length}`,
    ""
  ];

  issues.forEach((issue) => {
    lines.push(`[${issue.severity}] ${issue.title}`);
    lines.push(`Suggestion: ${issue.suggestion}`);
    lines.push("");
  });

  if (!issues.length) {
    lines.push("No obvious issues matched the current rule set.");
  }

  return lines.join("\n");
}

function persistState(code, report) {
  localStorage.setItem(storageKeys.code, code);
  localStorage.setItem(storageKeys.report, report);
}

function restoreCode() {
  const savedCode = localStorage.getItem(storageKeys.code);
  if (savedCode) {
    codeInput.value = savedCode;
  }
}

async function loadRules() {
  const response = await fetch("rules.json");
  if (!response.ok) {
    throw new Error("Could not load rules.json");
  }
  rules = await response.json();
}

function clearUI() {
  codeInput.value = "";
  warning.classList.add("hidden");
  document.getElementById("score-value").textContent = "--";
  document.getElementById("security-level").textContent = "--";
  document.getElementById("issue-count").textContent = "0";
  document.getElementById("severity-mix").textContent = "L:0 M:0 H:0 C:0";
  resultsContainer.innerHTML = "";
  checklistContainer.innerHTML = "";
  lastReportText = "";
  persistState("", "");
}

function runScan() {
  const code = codeInput.value.trim();

  if (!code) {
    warning.classList.remove("hidden");
    return;
  }

  warning.classList.add("hidden");
  const issues = scanCode(code);
  const summary = computeSummary(issues);
  setSummary(summary, issues.length);
  renderResults(issues);
  buildChecklist(code, issues);
  const report = buildTextReport(summary, issues);
  lastReportText = report;
  persistState(codeInput.value, report);
}

async function copyReport() {
  const reportToCopy = lastReportText || localStorage.getItem(storageKeys.report) || "No report generated yet.";
  try {
    await navigator.clipboard.writeText(reportToCopy);
  } catch {}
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
    restoreCode();
    bindEvents();
  } catch (error) {
    resultsContainer.innerHTML = `<article class="issue-card"><p class="issue-text">${error.message}</p></article>`;
  }
}

bootstrap();
