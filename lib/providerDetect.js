// Best-effort, pattern-based identification of the email provider from MX
// hostnames. Informational only - never affects the score.

const PROVIDER_PATTERNS = [
    { name: "Google Workspace", pattern: /\.google\.com$|googlemail\.com$/i },
    { name: "Microsoft 365", pattern: /mail\.protection\.outlook\.com$/i },
    { name: "Zoho Mail", pattern: /zoho(?:eu|in)?\.com$/i },
    { name: "Proofpoint", pattern: /pphosted\.com$/i },
    { name: "Mimecast", pattern: /mimecast\.com$/i },
    { name: "Yahoo", pattern: /yahoodns\.net$/i },
    { name: "Fastmail", pattern: /messagingengine\.com$/i },
    { name: "Amazon SES / WorkMail", pattern: /amazonaws\.com$/i },
    { name: "GoDaddy", pattern: /secureserver\.net$/i },
    { name: "iCloud Mail", pattern: /icloud\.com$/i },
    { name: "Mailgun", pattern: /mailgun\.org$/i },
    { name: "SendGrid", pattern: /sendgrid\.net$/i }
];

function detectProvider(mxRecords = []) {
    for (const mx of mxRecords) {
        const match = PROVIDER_PATTERNS.find(p => p.pattern.test(mx.exchange));
        if (match) return match.name;
    }

    return null;
}

module.exports = { detectProvider };
