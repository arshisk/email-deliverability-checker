// Deterministic, rule-based scoring. The LLM never decides the score -
// it only explains what these rules already found.

const WEIGHTS = {
    mx: 20,
    spf: 20,
    dmarc: 30,
    dkim: 30
};

function scoreMX(mx, issues) {
    if (mx.found) return WEIGHTS.mx;

    issues.push({
        severity: "critical",
        check: "mx",
        message: "No MX record found. Mail cannot be delivered to this domain at all.",
        fix: "Add an MX record pointing to your email provider's mail server (e.g. from your provider's setup guide)."
    });

    return 0;
}

function scoreSPF(spf, issues) {
    if (spf.valid) return WEIGHTS.spf;

    if (!spf.found) {
        issues.push({
            severity: "critical",
            check: "spf",
            message: "No SPF record found. Anyone can forge email that claims to be from this domain.",
            fix: 'Add a TXT record at your root domain: v=spf1 mx ~all (adjust the mechanisms to match the services that actually send mail for you).'
        });

        return 0;
    }

    if (spf.permissiveAll) {
        issues.push({
            severity: "critical",
            check: "spf",
            message: `SPF record found but critically misconfigured: ${spf.issue}`,
            fix: 'Change the final mechanism from "+all" (or bare "all") to "~all" (soft fail) or "-all" (hard fail).'
        });

        return 0;
    }

    issues.push({
        severity: "warning",
        check: "spf",
        message: `SPF record found but invalid: ${spf.issue}`,
        fix: spf.issue && spf.issue.includes("lookups")
            ? "Flatten or remove unnecessary \"include\" mechanisms to get back under the 10-lookup limit."
            : "Fix the SPF record so it has exactly one \"all\" mechanism and no duplicate records."
    });

    return 10;
}

function scoreDMARC(dmarc, issues) {
    if (!dmarc.found) {
        issues.push({
            severity: "critical",
            check: "dmarc",
            message: "No DMARC record found. Without it, SPF/DKIM failures aren't reported or acted on.",
            fix: 'Add a TXT record at _dmarc.yourdomain.com: v=DMARC1; p=none; rua=mailto:you@yourdomain.com (start at p=none, then move to quarantine/reject).'
        });

        return 0;
    }

    if (!dmarc.valid) {
        issues.push({
            severity: "warning",
            check: "dmarc",
            message: `DMARC record found but invalid: ${dmarc.issue}`,
            fix: "Fix the record so it starts with v=DMARC1; and has a p= tag of none, quarantine or reject."
        });

        return 5;
    }

    if (dmarc.policy === "none") {
        issues.push({
            severity: "warning",
            check: "dmarc",
            message: 'DMARC policy is "none" - failing messages are monitored but not blocked.',
            fix: "Once you've reviewed DMARC reports and confirmed legitimate senders pass, move to p=quarantine or p=reject."
        });

        return 15;
    }

    if (dmarc.policy === "quarantine") return 22;

    return WEIGHTS.dmarc; // reject
}

function scoreDKIM(dkim, issues) {
    if (dkim.found) return WEIGHTS.dkim;

    issues.push({
        severity: "info",
        check: "dkim",
        message: "No DKIM record found at common selectors. This isn't conclusive - your provider may use a custom selector.",
        fix: "Enable DKIM signing in your email provider's admin console and publish the selector record it gives you."
    });

    return 10;
}

// BIMI is cosmetic (a brand logo in supporting inboxes) and most mailbox
// providers only honor it when DMARC is enforced, so it never affects the
// score - it's only worth flagging when the domain actually qualifies.
function noteBIMI(bimi, dmarc, issues) {
    if (bimi.found) return;

    const dmarcEnforced =
        dmarc.valid &&
        (dmarc.policy === "reject" || (dmarc.policy === "quarantine" && dmarc.pct === 100));

    if (!dmarcEnforced) return;

    issues.push({
        severity: "info",
        check: "bimi",
        message: "No BIMI record found. Your DMARC policy is already enforced, so you qualify to show your logo in inboxes that support BIMI (e.g. Gmail, Yahoo).",
        fix: 'Add a TXT record at default._bimi.yourdomain.com: v=BIMI1; l=https://yourdomain.com/logo.svg (a square SVG Tiny PS logo, served over HTTPS).'
    });
}

function scoreResults({ mx, spf, dmarc, dkim, bimi }) {
    const issues = [];

    const score =
        scoreMX(mx, issues) +
        scoreSPF(spf, issues) +
        scoreDMARC(dmarc, issues) +
        scoreDKIM(dkim, issues);

    if (bimi) noteBIMI(bimi, dmarc, issues);

    return { score, issues };
}

module.exports = { scoreResults };
