const express = require("express");
const dns = require("dns").promises;

const app = express();
const PORT = 3000;

app.use(express.json());


// 1. Domain validation
function isValidDomain(domain) {
    if (domain.length > 253) return false;

    const labels = domain.split(".");

    if (labels.length < 2) return false;

    return labels.every(label => {
        return (
            label.length >= 1 &&
            label.length <= 63 &&
            /^[a-zA-Z0-9-]+$/.test(label) &&
            /^[a-zA-Z0-9]/.test(label) &&
            /[a-zA-Z0-9]$/.test(label)
        );
    });
}


// 2. Check MX records
async function checkMX(domain) {
    try {
        const records = await dns.resolveMx(domain);

        return {
            found: records.length > 0,
            records
        };

    } catch (error) {
        return {
            found: false,
            records: [],
            error: error.code
        };
    }
}


// 3. Check SPF records
async function checkSPF(domain) {
    try {
        const records = await dns.resolveTxt(domain);

        const spfRecords = records
            .map(record => record.join(""))
            .filter(record => /^v=spf1(?:\s|$)/i.test(record));

        if (spfRecords.length === 0) {
            return {
                found: false,
                valid: false,
                records: [],
                issue: "No SPF record found"
            };
        }

        if (spfRecords.length > 1) {
            return {
                found: true,
                valid: false,
                records: spfRecords,
                issue: "Multiple SPF records found"
            };
        }

        return {
            found: true,
            valid: true,
            records: spfRecords
        };

    } catch (error) {
        return {
            found: false,
            valid: false,
            records: [],
            error: error.code
        };
    }
}


// 4. Check DMARC records
async function checkDMARC(domain) {
    try {
        const records = await dns.resolveTxt(`_dmarc.${domain}`);

        const dmarcRecords = records
            .map(record => record.join(""))
            .filter(record => /^v=DMARC1(?:;|$)/i.test(record));

        if (dmarcRecords.length === 0) {
            return {
                found: false,
                valid: false,
                records: [],
                issue: "No DMARC record found"
            };
        }

        if (dmarcRecords.length > 1) {
            return {
                found: true,
                valid: false,
                records: dmarcRecords,
                issue: "Multiple DMARC records found"
            };
        }

        const record = dmarcRecords[0];

        const tags = {};

        record.split(";").forEach(part => {
            const [key, ...value] = part.split("=");

            if (key && value.length) {
                tags[key.trim().toLowerCase()] = value.join("=").trim();
            }
        });

        const policy = tags.p?.toLowerCase();

        if (
            tags.v?.toUpperCase() !== "DMARC1" ||
            !["none", "quarantine", "reject"].includes(policy)
        ) {
            return {
                found: true,
                valid: false,
                records: dmarcRecords,
                issue: "Invalid DMARC version or policy"
            };
        }

        return {
            found: true,
            valid: true,
            policy,
            records: dmarcRecords
        };

    } catch (error) {
        return {
            found: false,
            valid: false,
            records: [],
            error: error.code
        };
    }
}


// 5. Domain checking API
app.post("/api/check", async (req, res) => {
    try {
        const { domain } = req.body;

        if (!domain || typeof domain !== "string") {
            return res.status(400).json({
                error: "Please provide a valid domain"
            });
        }

        const cleanDomain = domain.trim().toLowerCase();

        if (!isValidDomain(cleanDomain)) {
            return res.status(400).json({
                error: "Invalid domain name"
            });
        }

        const mxResult = await checkMX(cleanDomain);
        const spfResult = await checkSPF(cleanDomain);
        const dmarcResult = await checkDMARC(cleanDomain);

        res.json({
            domain: cleanDomain,
            mx: mxResult,
            spf: spfResult,
            dmarc: dmarcResult
        });

    } catch (error) {
        res.status(500).json({
            error: "Something went wrong while checking the domain"
        });
    }
});


// 6. Health check
app.get("/health", (req, res) => {
    res.json({
        status: "OK",
        message: "Email Deliverability Checker is running!"
    });
});


// 7. Start server
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
