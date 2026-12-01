const form = document.getElementById("check-form");
const input = document.getElementById("domain-input");
const button = document.getElementById("check-btn");
const errorBox = document.getElementById("error");
const results = document.getElementById("results");

const gauge = document.getElementById("gauge");
const scoreValue = document.getElementById("score-value");
const resultDomain = document.getElementById("result-domain");
const scoreLabel = document.getElementById("score-label");
const providerLabel = document.getElementById("provider-label");
const badgeRow = document.getElementById("badge-row");
const summaryCard = document.getElementById("summary-card");
const llmSummary = document.getElementById("llm-summary");
const llmSource = document.getElementById("llm-source");
const fixList = document.getElementById("fix-list");

const TIER_COLOR = {
    good: "#1a9c56",
    warn: "#b9780a",
    bad: "#d33a3a"
};

const TIER_ICON = {
    good: "✓",
    warn: "⚠",
    bad: "✕"
};

function showError(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
    results.hidden = true;
}

function hideError() {
    errorBox.hidden = true;
}

function scoreTier(score) {
    if (score >= 80) return "good";
    if (score >= 50) return "warn";
    return "bad";
}

function recordTier(record, optional) {
    if (record.valid === false) return record.found ? "warn" : (optional ? "warn" : "bad");
    if (record.found) return "good";
    return optional ? "warn" : "bad";
}

function recordStatusText(record, optional) {
    if (!record.found) return optional ? "Not set up (optional)" : "Not found";
    if (record.valid === false) return "Issue found";
    return "Valid";
}

function renderBadge(label, record, optional = false) {
    const tier = recordTier(record, optional);
    const badge = document.createElement("span");

    badge.className = `badge ${tier}`;
    badge.textContent = `${TIER_ICON[tier]} ${label}`;
    badge.title = `${label}: ${recordStatusText(record, optional)}`;

    return badge;
}

async function copyToClipboard(text, btn) {
    try {
        await navigator.clipboard.writeText(text);
        const original = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = original; }, 1500);
    } catch {
        // Clipboard API unavailable (e.g. insecure context) - fail silently.
    }
}

function renderFix(issue) {
    const li = document.createElement("li");

    const title = issue.issue || issue.message || "";

    const issueEl = document.createElement("div");
    issueEl.className = "issue";
    issueEl.textContent = issue.check ? `${issue.check.toUpperCase()}: ${title}` : title;
    li.append(issueEl);

    if (issue.explanation && issue.explanation !== title) {
        const explanationEl = document.createElement("div");
        explanationEl.className = "explanation";
        explanationEl.textContent = issue.explanation;
        li.append(explanationEl);
    }

    const suggestion = issue.dns_record_suggestion || issue.fix;

    if (suggestion) {
        const box = document.createElement("div");
        box.className = "record-box";

        const pre = document.createElement("pre");
        pre.textContent = suggestion;

        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "copy-btn";
        copyBtn.textContent = "Copy";
        copyBtn.addEventListener("click", () => copyToClipboard(suggestion, copyBtn));

        box.append(pre, copyBtn);
        li.append(box);
    }

    return li;
}

form.addEventListener("submit", async event => {
    event.preventDefault();
    hideError();

    const domain = input.value.trim();

    if (!domain) return;

    button.disabled = true;
    button.textContent = "Checking...";

    try {
        const response = await fetch("/api/check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain })
        });

        const data = await response.json();

        if (!response.ok) {
            showError(data.error || "Something went wrong.");
            return;
        }

        const tier = scoreTier(data.score);

        resultDomain.textContent = data.domain;
        scoreValue.textContent = data.score;
        gauge.style.setProperty("--pct", data.score);
        gauge.style.setProperty("--gauge-color", TIER_COLOR[tier]);
        scoreLabel.textContent =
            data.score >= 80 ? "Excellent - well configured" :
            data.score >= 50 ? "Some issues to fix" :
            "Needs attention";
        scoreLabel.style.color = TIER_COLOR[tier];

        if (data.provider) {
            providerLabel.textContent = `Detected: ${data.provider}`;
            providerLabel.hidden = false;
        } else {
            providerLabel.hidden = true;
        }

        badgeRow.innerHTML = "";
        badgeRow.append(
            renderBadge("MX", data.records.mx),
            renderBadge("SPF", data.records.spf),
            renderBadge("DMARC", data.records.dmarc),
            renderBadge("DKIM", data.records.dkim),
            renderBadge("BIMI", data.records.bimi, true)
        );

        const hasIssues = (data.issues || []).length > 0;
        summaryCard.style.background = hasIssues ? "var(--warn-bg)" : "var(--good-bg)";
        summaryCard.style.borderColor = hasIssues ? "#f3e3b8" : "#bfe8cf";

        llmSummary.textContent = data.explanation?.summary || "No summary available.";
        llmSource.textContent = data.explanation?.source === "llm"
            ? "AI-generated summary"
            : "Static summary (AI explanation unavailable)";

        fixList.innerHTML = "";

        const fixes = data.explanation?.fixes || [];

        if (fixes.length === 0) {
            const li = document.createElement("li");
            li.className = "empty";
            li.textContent = "No issues found.";
            fixList.append(li);
        } else {
            fixes.forEach(fix => fixList.append(renderFix(fix)));
        }

        results.hidden = false;
    } catch (err) {
        showError("Could not reach the server. Please try again.");
    } finally {
        button.disabled = false;
        button.textContent = "Check domain";
    }
});
