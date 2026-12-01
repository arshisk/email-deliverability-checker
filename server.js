require("dotenv").config();

const path = require("path");
const express = require("express");
const rateLimit = require("express-rate-limit");

const { isValidDomain } = require("./lib/validate");
const { checkMX, checkSPF, checkDMARC, checkDKIM, checkBIMI } = require("./lib/dnsChecks");
const { scoreResults } = require("./lib/scoring");
const { explainResults } = require("./lib/llm");
const { detectProvider } = require("./lib/providerDetect");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const checkLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Too many checks from this IP. Please try again later." }
});

// Domain checking API
app.post("/api/check", checkLimiter, async (req, res) => {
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

        const [mx, spf, dmarc, dkim, bimi] = await Promise.all([
            checkMX(cleanDomain),
            checkSPF(cleanDomain),
            checkDMARC(cleanDomain),
            checkDKIM(cleanDomain),
            checkBIMI(cleanDomain)
        ]);

        const { score, issues } = scoreResults({ mx, spf, dmarc, dkim, bimi });
        const provider = detectProvider(mx.records);

        const explanation = await explainResults({
            domain: cleanDomain,
            score,
            issues,
            mx,
            spf,
            dmarc,
            dkim,
            bimi
        });

        res.json({
            domain: cleanDomain,
            score,
            provider,
            records: { mx, spf, dmarc, dkim, bimi },
            issues,
            explanation
        });
    } catch (error) {
        res.status(500).json({
            error: "Something went wrong while checking the domain"
        });
    }
});

// Health check endpoint (also used by the free keep-alive pinger)
app.get("/health", (req, res) => {
    res.json({
        status: "OK",
        message: "Email Deliverability Checker is running!"
    });
});

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
