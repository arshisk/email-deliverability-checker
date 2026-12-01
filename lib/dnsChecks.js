const dns = require("dns").promises;

const SPF_LOOKUP_LIMIT = 10;
const SPF_MAX_RECURSION_DEPTH = 10;

const DKIM_SELECTORS = [
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "s1",
    "s2",
    "mail",
    "dkim",
    "smtp"
];

// 1. MX records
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

// Fetch the single SPF record (if any) for a domain, used for SPF and for
// recursively resolving "include:" / "redirect=" targets.
async function getSpfRecord(domain) {
    const records = await dns.resolveTxt(domain);

    const spfRecords = records
        .map(record => record.join(""))
        .filter(record => /^v=spf1(?:\s|$)/i.test(record));

    return spfRecords[0] || null;
}

// Counts DNS-querying SPF mechanisms (include, a, mx, ptr, exists, redirect)
// recursively, per RFC 7208's 10-lookup limit.
async function countSpfLookups(record, visited = new Set(), depth = 0) {
    if (depth > SPF_MAX_RECURSION_DEPTH) {
        return { count: 0, truncated: true };
    }

    const terms = record.trim().split(/\s+/).slice(1);
    let count = 0;
    let truncated = false;

    for (const term of terms) {
        const mech = term.replace(/^[+\-~?]/, "");

        const includeMatch = mech.match(/^include:(.+)$/i);
        const redirectMatch = mech.match(/^redirect=(.+)$/i);
        const isSimpleLookup = /^(a|mx|ptr)(:.*)?$/i.test(mech);
        const isExists = /^exists:/i.test(mech);

        if (includeMatch || redirectMatch) {
            count += 1;

            const target = (includeMatch || redirectMatch)[1];

            if (target && !visited.has(target)) {
                visited.add(target);

                try {
                    const targetRecord = await getSpfRecord(target);

                    if (targetRecord) {
                        const nested = await countSpfLookups(targetRecord, visited, depth + 1);
                        count += nested.count;
                        truncated = truncated || nested.truncated;
                    }
                } catch {
                    // Unresolvable include/redirect target: it still consumed
                    // one lookup, which is already counted above.
                }
            }
        } else if (isSimpleLookup || isExists) {
            count += 1;
        }
    }

    return { count, truncated };
}

// 2. SPF record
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
                issue: "Multiple SPF records found (only one is allowed per domain)"
            };
        }

        const record = spfRecords[0];
        const terms = record.trim().split(/\s+/).slice(1);

        // The "all" mechanism's qualifier defaults to "+" (pass) when none is
        // written, so a bare "all" is exactly as permissive as "+all".
        const allTerm = terms.find(term => /^[+\-~?]?all$/i.test(term));
        const allQualifier = allTerm ? (/^[+\-~?]/.test(allTerm) ? allTerm[0] : "+") : null;

        // A "redirect=" modifier substitutes the target record's own "all"
        // mechanism, so a record isn't incomplete just for lacking its own.
        const hasRedirect = /(?:^|\s)redirect=/i.test(record);
        const hasAll = !!allTerm || hasRedirect;

        const { count: lookupCount, truncated } = await countSpfLookups(record);

        const overLimit = lookupCount > SPF_LOOKUP_LIMIT;

        if (overLimit) {
            return {
                found: true,
                valid: false,
                records: spfRecords,
                lookupCount,
                issue: `SPF record uses ${lookupCount} DNS lookups, over the RFC 7208 limit of ${SPF_LOOKUP_LIMIT} (receivers may treat it as a permanent error)`
            };
        }

        if (allQualifier === "+") {
            return {
                found: true,
                valid: false,
                permissiveAll: true,
                records: spfRecords,
                lookupCount,
                issue: 'SPF ends in "+all" (explicit or default qualifier), which tells receivers to accept mail from ANY server as this domain - this defeats the purpose of SPF'
            };
        }

        if (!hasAll) {
            return {
                found: true,
                valid: false,
                records: spfRecords,
                lookupCount,
                issue: "SPF record has no \"all\" mechanism, so it doesn't say what to do with unlisted senders"
            };
        }

        return {
            found: true,
            valid: true,
            records: spfRecords,
            lookupCount,
            truncated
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

// 3. DMARC record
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
                issue: "Multiple DMARC records found (only one is allowed per domain)"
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
            pct: tags.pct ? Number(tags.pct) : 100,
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

// 4. DKIM record (probes common selectors; a domain using a custom selector
// will show as not found even if DKIM is actually configured)
async function checkDKIM(domain) {
    const results = await Promise.allSettled(
        DKIM_SELECTORS.map(async selector => {
            const records = await dns.resolveTxt(`${selector}._domainkey.${domain}`);
            const joined = records.map(r => r.join("")).join(" ");

            return { selector, record: joined };
        })
    );

    const found = results
        .filter(r => r.status === "fulfilled")
        .map(r => r.value)
        .filter(r => /v=DKIM1/i.test(r.record) || /p=/i.test(r.record));

    if (found.length === 0) {
        return {
            found: false,
            valid: false,
            selectors: [],
            selectorsChecked: DKIM_SELECTORS,
            issue: "No DKIM record found at common selectors (a custom selector may still be in use)"
        };
    }

    return {
        found: true,
        valid: true,
        selectors: found.map(f => f.selector),
        records: found.map(f => f.record),
        selectorsChecked: DKIM_SELECTORS
    };
}

// 5. BIMI record (cosmetic: shows a brand logo in inboxes that support it).
// Most mailbox providers only honor BIMI when DMARC is enforced, so this is
// purely informational and never affects the score.
async function checkBIMI(domain) {
    try {
        const records = await dns.resolveTxt(`default._bimi.${domain}`);

        const bimiRecords = records
            .map(record => record.join(""))
            .filter(record => /^v=BIMI1(?:;|$)/i.test(record));

        if (bimiRecords.length === 0) {
            return {
                found: false,
                valid: false,
                records: [],
                issue: "No BIMI record found"
            };
        }

        const record = bimiRecords[0];
        const tags = {};

        record.split(";").forEach(part => {
            const [key, ...value] = part.split("=");

            if (key && value.length) {
                tags[key.trim().toLowerCase()] = value.join("=").trim();
            }
        });

        if (!tags.l) {
            return {
                found: true,
                valid: false,
                records: bimiRecords,
                issue: "BIMI record found but missing a logo URL (l= tag)"
            };
        }

        return {
            found: true,
            valid: true,
            logoUrl: tags.l,
            authority: tags.a || null,
            records: bimiRecords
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

module.exports = { checkMX, checkSPF, checkDMARC, checkDKIM, checkBIMI };
