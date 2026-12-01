const form = document.getElementById("check-form");
const input = document.getElementById("domain-input");
const button = document.getElementById("check-btn");
const errorBox = document.getElementById("error");
const results = document.getElementById("results");

const scoreRing = document.getElementById("score-ring");
const scoreValue = document.getElementById("score-value");
const resultDomain = document.getElementById("result-domain");
const scoreLabel = document.getElementById("score-label");
const recordsGrid = document.getElementById("records-grid");
const llmSummary = document.getElementById("llm-summary");
const llmSource = document.getElementById("llm-source");
const fixList = document.getElementById("fix-list");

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

function recordTier(record) {
    if (record.valid || (record.found && record.valid !== false)) return "good";
    if (record.found) return "warn";
    return "bad";
}

function renderRecordPill(label, record) {
    const pill = document.createElement("div");
    const tier = recordTier(record);

    pill.className = `record-pill ${tier}`;

    const labelEl = document.createElement("div");
    labelEl.className = "label";
    labelEl.textContent = label;

    const statusEl = document.createElement("div");
    statusEl.className = "status";
    statusEl.textContent = record.found
        ? (record.valid === false ? "Found (issue)" : "Found")
        : "Not found";

    pill.append(labelEl, statusEl);
    return pill;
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
        explanationEl.textContent = issue.explanation;
        li.append(explanationEl);
    }

    const suggestion = issue.dns_record_suggestion || issue.fix;

    if (suggestion) {
        const pre = document.createElement("pre");
        pre.textContent = suggestion;
        li.append(pre);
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

        resultDomain.textContent = data.domain;
        scoreValue.textContent = data.score;
        scoreRing.className = `score-ring ${scoreTier(data.score)}`;
        scoreLabel.textContent =
            data.score >= 80 ? "Well configured" :
            data.score >= 50 ? "Some issues to fix" :
            "Needs attention";

        recordsGrid.innerHTML = "";
        recordsGrid.append(
            renderRecordPill("MX", data.records.mx),
            renderRecordPill("SPF", data.records.spf),
            renderRecordPill("DMARC", data.records.dmarc),
            renderRecordPill("DKIM", data.records.dkim)
        );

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
