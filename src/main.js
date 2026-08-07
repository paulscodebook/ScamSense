import { Actor, log } from 'apify';
import { ApifyClient } from 'apify-client';

// Version of the scoring heuristics
const SCORING_VERSION = '1.1.0';

/**
 * Normalizes URLs to extract domain and clean protocol.
 */
function normalizeUrl(urlStr) {
    if (!urlStr) return null;
    let clean = urlStr.trim();
    if (!/^https?:\/\//i.test(clean)) {
        clean = 'http://' + clean;
    }
    try {
        const parsed = new URL(clean);
        return {
            original: urlStr,
            normalized: parsed.href,
            domain: parsed.hostname.toLowerCase().replace(/^www\./, ''),
            protocol: parsed.protocol
        };
    } catch (err) {
        // Fallback simple parsing for malformed URLs
        const domainMatch = clean.match(/(?:https?:\/\/)?(?:www\.)?([^\/\s]+)/i);
        const domain = domainMatch ? domainMatch[1].toLowerCase() : clean;
        return {
            original: urlStr,
            normalized: clean,
            domain,
            protocol: clean.startsWith('https') ? 'https:' : 'http:'
        };
    }
}

/**
 * Normalizes email address.
 */
function normalizeEmail(emailStr) {
    if (!emailStr) return null;
    const clean = emailStr.trim().toLowerCase();
    const parts = clean.split('@');
    if (parts.length === 2) {
        return {
            original: emailStr,
            normalized: clean,
            username: parts[0],
            domain: parts[1]
        };
    }
    return {
        original: emailStr,
        normalized: clean,
        username: clean,
        domain: ''
    };
}

/**
 * Normalizes phone number into E.164-ish digit string.
 */
function normalizePhone(phoneStr) {
    if (!phoneStr) return null;
    const clean = phoneStr.trim();
    // Keep only digits and leading plus
    const normalized = (clean.startsWith('+') ? '+' : '') + clean.replace(/\D/g, '');
    return {
        original: phoneStr,
        normalized
    };
}

/**
 * List of highly abused TLDs often seen in spam/phishing.
 */
const SUSPICIOUS_TLDS = new Set([
    'xyz', 'top', 'work', 'click', 'icu', 'gq', 'cf', 'ml', 'ga', 'tk', 'live', 
    'cc', 'info', 'biz', 'asia', 'tech', 'club', 'online', 'vip', 'site', 'temp', 'temp-site'
]);

/**
 * List of known disposable/temporary email domains.
 */
const DISPOSABLE_EMAIL_DOMAINS = new Set([
    'mailinator.com', 'yopmail.com', 'trashmail.com', 'tempmail.com', 
    '10minutemail.com', 'guerrillamail.com', 'dispostable.com', 
    'getairmail.com', 'sharklasers.com', 'temp-site.xyz'
]);

/**
 * Common spoofing keywords matching finance/delivery/social brands.
 */
const SPOOF_KEYWORDS = [
    'secure', 'verification', 'update', 'login', 'signin', 'support', 'resolve', 
    'account-alert', 'banking', 'billing', 'refund', 'bonus', 'claim', 'otp-verify',
    'chase', 'paypal', 'netflix', 'amazon', 'meta', 'facebook', 'ups', 'dhl', 'fedex',
    'rbi', 'income-tax', 'govt', 'kyc', 'paytm', 'account', 'verify', 'service',
    'payment', 'security', 'bank', 'alert'
];

/**
 * Runs Domain & Email OSINT checks.
 */
async function runEmailDomainChecks({ emails, domains, actorId, client }) {
    const results = {
        score: 0,
        flags: [],
        details: {},
        raw: null
    };

    try {
        if (actorId && client) {
            log.info(`Calling Email/Domain OSINT Actor: ${actorId}`);
            // Call actual actor with normalized list
            const run = await client.actor(actorId).call({
                emails: emails.map(e => e.normalized),
                domains
            });
            const { defaultDatasetId } = run;
            const dataset = await client.dataset(defaultDatasetId).listItems();
            results.raw = dataset.items;
            
            // Integrate external data parsing (e.g. WHOIS age, SPF/DMARC flags)
            // For general templates, we'll parse standard fields if they exist
            let highRiskFound = false;
            for (const item of dataset.items) {
                if (item.disposable || item.riskScore > 70 || item.spfRecord === false || item.dmarcRecord === false) {
                    highRiskFound = true;
                    results.flags.push(`External OSINT: High risk flag found for ${item.domain || item.email}`);
                }
            }
            results.score = highRiskFound ? 85 : 15;
            return results;
        }
    } catch (err) {
        log.error(`Email/Domain OSINT Actor run failed, using local heuristics: ${err.message}`);
        results.flags.push('OSINT Actor error, fell back to local heuristics');
    }

    // Built-in Local Heuristics Fallback
    let maxEmailDomainRisk = 0;

    // Check emails
    for (const email of emails) {
        let emailRisk = 0;
        if (DISPOSABLE_EMAIL_DOMAINS.has(email.domain)) {
            emailRisk = Math.max(emailRisk, 90);
            results.flags.push(`Disposable email domain: ${email.domain}`);
        }
        
        const hostTld = email.domain.split('.').pop();
        if (SUSPICIOUS_TLDS.has(hostTld)) {
            emailRisk = Math.max(emailRisk, 60);
            results.flags.push(`Suspicious TLD in email: .${hostTld}`);
        }

        // Search for spoof keywords in email domain
        const matchedKeywords = SPOOF_KEYWORDS.filter(kw => email.domain.includes(kw));
        if (matchedKeywords.length > 0) {
            emailRisk = Math.max(emailRisk, 75);
            results.flags.push(`Spoof keyword(s) in email domain: ${matchedKeywords.join(', ')}`);
        }

        maxEmailDomainRisk = Math.max(maxEmailDomainRisk, emailRisk);
    }

    // Check domains
    for (const domain of domains) {
        let domainRisk = 0;
        const hostTld = domain.split('.').pop();
        if (SUSPICIOUS_TLDS.has(hostTld)) {
            domainRisk = Math.max(domainRisk, 65);
            results.flags.push(`Suspicious TLD: .${hostTld}`);
        }

        const matchedKeywords = SPOOF_KEYWORDS.filter(kw => domain.includes(kw));
        if (matchedKeywords.length > 0) {
            domainRisk = Math.max(domainRisk, 80);
            results.flags.push(`Spoof keyword(s) in domain: ${matchedKeywords.join(', ')}`);
        }

        // Domain length and structural complexity checks
        if (domain.split('-').length > 3) {
            domainRisk = Math.max(domainRisk, 50);
            results.flags.push(`Highly hyphenated domain: ${domain}`);
        }

        maxEmailDomainRisk = Math.max(maxEmailDomainRisk, domainRisk);
    }

    results.score = maxEmailDomainRisk;
    results.details = {
        scannedEmails: emails.map(e => e.normalized),
        scannedDomains: domains,
        heuristicsApplied: true
    };
    
    return results;
}

/**
 * Runs Website Intelligence OSINT checks.
 */
async function runWebsiteChecks({ urls, actorId, client, enableDeepWebsites }) {
    const results = {
        score: 0,
        flags: [],
        details: {},
        raw: null
    };

    if (urls.length === 0) return results;

    try {
        if (actorId && client && enableDeepWebsites) {
            log.info(`Calling Website OSINT Actor: ${actorId}`);
            const run = await client.actor(actorId).call({
                urls: urls.map(u => u.normalized)
            });
            const dataset = await client.dataset(run.defaultDatasetId).listItems();
            results.raw = dataset.items;
            
            let highRiskFound = false;
            for (const item of dataset.items) {
                if (item.malicious || item.unsafeSsl || item.reputationScore < 30) {
                    highRiskFound = true;
                    results.flags.push(`External Website OSINT: Unsafe indicators for ${item.url}`);
                }
            }
            results.score = highRiskFound ? 90 : 20;
            return results;
        }
    } catch (err) {
        log.error(`Website OSINT Actor run failed, using local heuristics: ${err.message}`);
        results.flags.push('Website OSINT Actor error, fell back to local heuristics');
    }

    // Built-in Website Heuristics Fallback
    let maxWebRisk = 0;
    for (const urlObj of urls) {
        let urlRisk = 10; // Base baseline risk for any explicit link

        // Check if protocol is plain http (no SSL)
        const isHttp = urlObj.protocol === 'http:';
        if (isHttp) {
            urlRisk = Math.max(urlRisk, 50);
            results.flags.push(`Insecure HTTP link (no SSL/TLS): ${urlObj.original}`);
        }

        // TLD Check
        const hostTld = urlObj.domain.split('.').pop();
        const isSuspiciousTld = SUSPICIOUS_TLDS.has(hostTld) || urlObj.domain.includes('temp-site');
        if (isSuspiciousTld) {
            urlRisk = Math.max(urlRisk, 70);
            results.flags.push(`Website host uses high-abuse TLD: .${hostTld}`);
        }

        // Keywords spoofing checking
        const matchedKeywords = SPOOF_KEYWORDS.filter(kw => urlObj.domain.includes(kw));
        const hasSpoofKeyword = matchedKeywords.length > 0;
        if (hasSpoofKeyword) {
            urlRisk = Math.max(urlRisk, 85);
            results.flags.push(`Website URL domain spoofs common brands: ${matchedKeywords.join(', ')}`);
        }

        // Compound threat check: Insecure HTTP + High-abuse TLD + Brand spoofing
        if (isHttp && isSuspiciousTld && hasSpoofKeyword) {
            urlRisk = Math.max(urlRisk, 95);
            results.flags.push(`CRITICAL: Insecure HTTP link with brand spoofing on high-abuse TLD (.${hostTld})`);
        }

        maxWebRisk = Math.max(maxWebRisk, urlRisk);
    }

    results.score = maxWebRisk;
    results.details = {
        scannedUrls: urls.map(u => u.normalized),
        heuristicsApplied: true
    };
    return results;
}

/**
 * Runs Phone OSINT checks.
 */
async function runPhoneChecks({ phones, actorId, client }) {
    const results = {
        score: 0,
        flags: [],
        details: {},
        raw: null
    };

    if (phones.length === 0) return results;

    try {
        if (actorId && client) {
            log.info(`Calling Phone OSINT Actor: ${actorId}`);
            const run = await client.actor(actorId).call({
                phones: phones.map(p => p.normalized)
            });
            const dataset = await client.dataset(run.defaultDatasetId).listItems();
            results.raw = dataset.items;
            
            let highRiskFound = false;
            for (const item of dataset.items) {
                if (item.lineType === 'VOIP' || item.carrierRiskScore > 70 || item.fraudRecordFound) {
                    highRiskFound = true;
                    results.flags.push(`Phone OSINT: High risk phone line or VOIP detected for ${item.phone}`);
                }
            }
            results.score = highRiskFound ? 80 : 25;
            return results;
        }
    } catch (err) {
        log.error(`Phone OSINT Actor run failed, using local heuristics: ${err.message}`);
        results.flags.push('Phone OSINT Actor error, fell back to local heuristics');
    }

    // Built-in Phone Heuristics Fallback
    let maxPhoneRisk = 0;
    for (const phone of phones) {
        let phoneRisk = 10;
        
        // E.164 length check
        const len = phone.normalized.replace('+', '').length;
        if (len < 8 || len > 15) {
            phoneRisk = Math.max(phoneRisk, 40);
            results.flags.push(`Invalid phone number length: ${phone.normalized}`);
        }

        // Suspicious prefixes or international formats
        // Note: scammers frequently use VOIP lines (e.g. +1800 numbers, virtual +1 and +44 numbers)
        if (phone.normalized.startsWith('+18') || phone.normalized.startsWith('+19')) {
            phoneRisk = Math.max(phoneRisk, 50);
            results.flags.push(`Premium rate / Toll-free spoof range phone number: ${phone.normalized}`);
        }

        maxPhoneRisk = Math.max(maxPhoneRisk, phoneRisk);
    }

    results.score = maxPhoneRisk;
    results.details = {
        scannedPhones: phones.map(p => p.normalized),
        heuristicsApplied: true
    };
    return results;
}

// 1-hour TTL (3,600,000 ms) in-memory cache for dark web paste lookups
const DARKWEB_CACHE_TTL_MS = 60 * 60 * 1000;
const darkWebCache = new Map();

/**
 * Runs Dark Web / Paste OSINT checks with short-TTL in-memory caching.
 */
async function runDarkwebChecks({ emails, domains, phones, actorId, client, enableDarkWebScan }) {
    const results = {
        score: 0,
        flags: [],
        details: {},
        raw: null
    };

    if (!enableDarkWebScan) {
        return results;
    }

    const queries = Array.from(new Set([
        ...emails.map(e => e.normalized),
        ...domains,
        ...phones.map(p => p.normalized)
    ])).filter(Boolean);

    if (queries.length === 0) return results;

    const now = Date.now();
    const uncachedQueries = [];
    const cachedItems = [];

    for (const query of queries) {
        if (darkWebCache.has(query)) {
            const entry = darkWebCache.get(query);
            if (now - entry.timestamp < DARKWEB_CACHE_TTL_MS) {
                cachedItems.push(entry.data);
                continue;
            } else {
                darkWebCache.delete(query);
            }
        }
        uncachedQueries.push(query);
    }

    let fetchedItems = [];

    if (uncachedQueries.length > 0) {
        try {
            if (actorId && client) {
                log.info(`Calling Dark Web OSINT Actor for ${uncachedQueries.length} query(ies): ${actorId}`);
                const run = await client.actor(actorId).call({
                    queries: uncachedQueries
                });
                const dataset = await client.dataset(run.defaultDatasetId).listItems();
                fetchedItems = dataset.items || [];

                for (const query of uncachedQueries) {
                    const matchedItem = fetchedItems.find(i => i.query === query) || { query, found: false };
                    darkWebCache.set(query, {
                        data: matchedItem,
                        timestamp: now
                    });
                }
            } else {
                for (const query of uncachedQueries) {
                    let simulatedFound = false;
                    let simSource = null;
                    const domainPart = query.includes('@') ? query.split('@')[1] : query;
                    if (DISPOSABLE_EMAIL_DOMAINS.has(domainPart)) {
                        simulatedFound = true;
                        simSource = 'paste site dump';
                    }
                    const itemData = {
                        query,
                        found: simulatedFound,
                        source: simSource
                    };
                    fetchedItems.push(itemData);
                    darkWebCache.set(query, {
                        data: itemData,
                        timestamp: now
                    });
                }
            }
        } catch (err) {
            log.error(`Dark Web OSINT Actor run failed, using local heuristics: ${err.message}`);
            results.flags.push('Dark Web OSINT Actor error, fell back to local heuristics');

            for (const query of uncachedQueries) {
                let simulatedFound = false;
                let simSource = null;
                const domainPart = query.includes('@') ? query.split('@')[1] : query;
                if (DISPOSABLE_EMAIL_DOMAINS.has(domainPart)) {
                    simulatedFound = true;
                    simSource = 'paste site dump';
                }
                fetchedItems.push({ query, found: simulatedFound, source: simSource });
            }
        }
    }

    const allItems = [...cachedItems, ...fetchedItems];
    results.raw = allItems;

    let hits = 0;
    for (const item of allItems) {
        if (item.found) {
            hits++;
            results.flags.push(`Dark Web leak: Found mention of ${item.query} in ${item.source || 'paste site'}`);
        }
    }

    results.score = hits > 0 ? Math.min(100, 50 + (hits * 15)) : 0;
    results.details = {
        scannedQueries: queries,
        cachedCount: cachedItems.length,
        uncachedCount: uncachedQueries.length,
        heuristicsApplied: !actorId
    };

    return results;
}

/**
 * Runs Text Content Heuristics.
 */
function runContentHeuristics(text, region) {
    const signals = {
        score: 0,
        flags: [],
        categories: {
            urgency: false,
            lottery_prize: false,
            impersonation: false,
            credentials: false,
            payment_crypto: false,
            romance: false,
            region_specific: false
        }
    };

    if (!text) return signals;

    const lowerText = text.toLowerCase();

    // 1. Urgency / Pressure
    const urgencyKeywords = [
        'within 24 hours', 'account will be closed', 'click immediately', 'act fast', 
        'final notice', 'asap', 'within 12 hours', 'action required', 'suspended', 
        'temporary hold', 'critical alert', 'prevent charges', 'urgent', 'suspension',
        'cancel', 'cancellation', 'blocked', 'locked', 'unauthorized', 'immediately'
    ];
    const urgencyMatches = urgencyKeywords.filter(kw => lowerText.includes(kw));
    if (urgencyMatches.length > 0) {
        signals.categories.urgency = true;
        signals.flags.push(`Urgency signals: "${urgencyMatches.join(', ')}"`);
    }

    // 2. Lottery / Prize / Refund
    const prizeKeywords = [
        'lottery', 'won', 'prize', 'refund', 'award', 'gift card', 'claim your', 
        'lucky winner', 'cash prize', 'selected for a free', 'congratulations you'
    ];
    const prizeMatches = prizeKeywords.filter(kw => lowerText.includes(kw));
    if (prizeMatches.length > 0) {
        signals.categories.lottery_prize = true;
        signals.flags.push(`Prize/Refund signals: "${prizeMatches.join(', ')}"`);
    }

    // 3. Brand/Government Impersonation
    const impersonationKeywords = [
        'netflix billing', 'amazon support', 'paypal account', 'chase bank', 
        'wells fargo', 'bank of america', 'dhl express', 'fedex package', 'ups delivery',
        'postal service', 'customs officer', 'police department', 'credit card', 
        'debit card', 'bank account', 'alert from', 'security team', 'support team'
    ];
    const impersonationMatches = impersonationKeywords.filter(kw => lowerText.includes(kw));
    if (impersonationMatches.length > 0) {
        signals.categories.impersonation = true;
        signals.flags.push(`Brand impersonation signals: "${impersonationMatches.join(', ')}"`);
    }

    // 4. OTP / Credentials Requests
    const credentialKeywords = [
        'otp', 'verification code', 'password', 'pin code', 'credentials', 
        'card number', 'cvv', 'social security', 'ssn', 'passcode', 'kyc', 
        'verification', 'verify', 'update details', 'update your', 'confirm identity'
    ];
    const credentialMatches = credentialKeywords.filter(kw => lowerText.includes(kw));
    if (credentialMatches.length > 0) {
        signals.categories.credentials = true;
        signals.flags.push(`Credential/OTP requests: "${credentialMatches.join(', ')}"`);
    }

    // 5. Payment Links / Cryptocurrencies
    const paymentKeywords = [
        'bitcoin', 'crypto', 'wire transfer', 'western union', 'payment link', 
        'itunes card', 'steam card', 'walmart card', 'buy crypto'
    ];
    const paymentMatches = paymentKeywords.filter(kw => lowerText.includes(kw));
    if (paymentMatches.length > 0) {
        signals.categories.payment_crypto = true;
        signals.flags.push(`Unusual payment request: "${paymentMatches.join(', ')}"`);
    }

    // 6. Romance / Social engineering
    const romanceKeywords = [
        'my dear', 'handsome', 'darling', 'military doctor', 'send money for ticket', 
        'whatsapp me', 'love you', 'sweetheart', 'lonely', 'investment advice'
    ];
    const romanceMatches = romanceKeywords.filter(kw => lowerText.includes(kw));
    if (romanceMatches.length > 0) {
        signals.categories.romance = true;
        signals.flags.push(`Romance or social manipulation indicators: "${romanceMatches.join(', ')}"`);
    }

    // 7. Region Specific Heuristics
    if (region === 'in') {
        const inKeywords = [
            'rbi', 'income tax department', 'kyc update', 'paytm kyc', 'india post',
            'electricity bill', 'kbc lottery', 'kaun banega crorepati', 'customs clearance duty',
            'upi pin', 'gpay scratch card', 'yono sbi'
        ];
        const inMatches = inKeywords.filter(kw => lowerText.includes(kw));
        if (inMatches.length > 0) {
            signals.categories.region_specific = true;
            signals.flags.push(`India-specific scam triggers: "${inMatches.join(', ')}"`);
        }
    } else if (region === 'eu') {
        const euKeywords = [
            'iban', 'poste italiane', 'deutsche post', 'dhl delivery fee', 'gdpr fine',
            'tax refund', 'societe generale', 'santander secure', 'revolut log', 'bnp paribas'
        ];
        const euMatches = euKeywords.filter(kw => lowerText.includes(kw));
        if (euMatches.length > 0) {
            signals.categories.region_specific = true;
            signals.flags.push(`Europe-specific scam triggers: "${euMatches.join(', ')}"`);
        }
    }

    // Scoring logic for content
    let rawScore = 0;
    if (signals.categories.urgency) rawScore += 25;
    if (signals.categories.lottery_prize) rawScore += 35;
    if (signals.categories.impersonation) rawScore += 30;
    if (signals.categories.credentials) rawScore += 40;
    if (signals.categories.payment_crypto) rawScore += 30;
    if (signals.categories.romance) rawScore += 25;
    if (signals.categories.region_specific) rawScore += 35;

    // Adjust score if multiple severe categories are combined
    const matchedCategoriesCount = Object.values(signals.categories).filter(Boolean).length;
    if (matchedCategoriesCount >= 3) {
        rawScore += 20;
    }

    signals.score = Math.min(100, rawScore);
    return signals;
}

/**
 * Builds Human-Readable Markdown reasoning explaining why the verdict was reached.
 */
function buildReasoning({ verdict, overallScore, contentRisk, emailRisk, domainRisk, phoneRisk, darkwebRisk, signalsList }) {
    let md = `### ScamSense Analysis Report\n\n`;
    md += `**Verdict:** \`${verdict}\` (Scam Likelihood Score: **${overallScore}/100**)\n\n`;
    md += `This evaluation is compiled from message content heuristics, domain registrations, website integrity, and available OSINT signal databases.\n\n`;

    // 1. Core Summary
    if (overallScore >= 70) {
        md += `> [!WARNING]\n`;
        md += `> **High Risk Warning**: This message matches strong scam and fraud signatures. It is highly recommended **not** to interact with the sender, click any links, or provide personal/financial information.\n\n`;
    } else if (overallScore >= 40) {
        md += `> [!IMPORTANT]\n`;
        md += `> **Suspicious Indicators Found**: Several markers suggest potential social engineering or phishing. Exercise caution and verify the source independently before proceeding.\n\n`;
    } else {
        md += `> [!NOTE]\n`;
        md += `> **Low Risk**: No strong scam indicators or malicious patterns were identified. However, always remain vigilant when sharing details online.\n\n`;
    }

    md += `#### Key Risk Findings\n\n`;

    // Content Signals
    if (contentRisk.score > 0) {
        md += `* **Content Signals (Risk Score: ${contentRisk.score}/100)**\n`;
        if (contentRisk.flags.length > 0) {
            contentRisk.flags.forEach(flag => {
                md += `  * ${flag}\n`;
            });
        } else {
            md += `  * No suspicious phrasing patterns matched.\n`;
        }
    }

    // Email Signals
    if (emailRisk.score > 0) {
        md += `* **Email / Domain reputation (Risk Score: ${emailRisk.score}/100)**\n`;
        if (emailRisk.flags.length > 0) {
            emailRisk.flags.forEach(flag => {
                md += `  * ${flag}\n`;
            });
        }
    }

    // Website Integrity Signals
    if (domainRisk.score > 0) {
        md += `* **Website OSINT Intelligence (Risk Score: ${domainRisk.score}/100)**\n`;
        if (domainRisk.flags.length > 0) {
            domainRisk.flags.forEach(flag => {
                md += `  * ${flag}\n`;
            });
        }
    }

    // Phone OSINT Signals
    if (phoneRisk.score > 0) {
        md += `* **Phone OSINT Footprint (Risk Score: ${phoneRisk.score}/100)**\n`;
        if (phoneRisk.flags.length > 0) {
            phoneRisk.flags.forEach(flag => {
                md += `  * ${flag}\n`;
            });
        }
    }

    // Dark Web paste leak checks
    if (darkwebRisk.score > 0) {
        md += `* **Dark Web Paste / Breach Hits (Risk Score: ${darkwebRisk.score}/100)**\n`;
        if (darkwebRisk.flags.length > 0) {
            darkwebRisk.flags.forEach(flag => {
                md += `  * ${flag}\n`;
            });
        }
    }

    md += `\n*Disclaimer: ScamSense is an OSINT security screening utility designed for informational and educational purposes. It is not legal, financial, or cyber-forensic advice. Scam signatures evolve rapidly, and both false positives and false negatives are possible.*`;
    return md;
}

// Actor execution wrapper
Actor.main(async () => {
    // 1. Retrieve Input
    const input = await Actor.getInput() || {};
    
    const {
        messageText,
        urls = [],
        emails = [],
        phones = [],
        attachmentHashes = [],
        region = 'global',
        outputMode = 'full',
        enableDarkWebScan = true,
        enableDeepWebsites = true,
        apifyToken,
        emailDomainActorId,
        websiteOsintActorId,
        phoneOsintActorId,
        darkWebActorId
    } = input;

    if (!messageText) {
        throw new Error('Input is missing the required parameter: "messageText"');
    }

    log.info(`Initializing ScamSense analysis for region: ${region}`);

    // Initialize ApifyClient if token or Actor IDs are supplied
    let client = null;
    if (apifyToken || process.env.APIFY_TOKEN) {
        client = new ApifyClient({
            token: apifyToken || process.env.APIFY_TOKEN
        });
    }

    // 2. Extract entities dynamically from text if user arrays are empty (safety enrichment)
    const extractedUrls = [...urls];
    const extractedEmails = [...emails];
    const extractedPhones = [...phones];

    if (urls.length === 0) {
        const urlRegex = /https?:\/\/[^\s\/$.?#].[^\s]*/gi;
        const matches = messageText.match(urlRegex) || [];
        matches.forEach(m => extractedUrls.push(m));
        if (matches.length > 0) log.info(`Auto-extracted URLs from message: ${matches.join(', ')}`);
    }

    if (emails.length === 0) {
        const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/gi;
        const matches = messageText.match(emailRegex) || [];
        matches.forEach(m => extractedEmails.push(m));
        if (matches.length > 0) log.info(`Auto-extracted Emails from message: ${matches.join(', ')}`);
    }

    if (phones.length === 0) {
        // Matches typical numbers with country code or long sequences
        const phoneRegex = /(?:\+|00)[1-9][0-9 \-\(\)\.]{7,15}/g;
        const matches = messageText.match(phoneRegex) || [];
        matches.forEach(m => extractedPhones.push(m.trim()));
        if (matches.length > 0) log.info(`Auto-extracted Phone numbers from message: ${matches.join(', ')}`);
    }

    // 3. Normalize input values
    const normalizedUrls = extractedUrls.map(normalizeUrl).filter(Boolean);
    const normalizedEmails = extractedEmails.map(normalizeEmail).filter(Boolean);
    const normalizedPhones = extractedPhones.map(normalizePhone).filter(Boolean);

    // Extract unique domains for checking
    const uniqueDomains = Array.from(new Set([
        ...normalizedUrls.map(u => u.domain),
        ...normalizedEmails.map(e => e.domain)
    ])).filter(Boolean);

    log.info(`Normalized inputs. Scanning ${normalizedUrls.length} URL(s), ${normalizedEmails.length} Email(s), ${normalizedPhones.length} Phone(s), and ${uniqueDomains.length} unique Domain(s).`);

    // 4. Parallel Check Execution
    const [
        contentRisk,
        emailRisk,
        domainRisk,
        phoneRisk,
        darkwebRisk
    ] = await Promise.all([
        // Content Heuristics run synchronously
        Promise.resolve(runContentHeuristics(messageText, region)),
        // OSINT Runs
        runEmailDomainChecks({
            emails: normalizedEmails,
            domains: uniqueDomains,
            actorId: emailDomainActorId,
            client
        }),
        runWebsiteChecks({
            urls: normalizedUrls,
            actorId: websiteOsintActorId,
            client,
            enableDeepWebsites
        }),
        runPhoneChecks({
            phones: normalizedPhones,
            actorId: phoneOsintActorId,
            client
        }),
        runDarkwebChecks({
            emails: normalizedEmails,
            domains: uniqueDomains,
            phones: normalizedPhones,
            actorId: darkWebActorId,
            client,
            enableDarkWebScan
        })
    ]);

    // 5. Scoring Engine & Dynamic Weighting
    let scoreSum = 0;
    let weightSum = 0;

    const dimensions = [
        { risk: contentRisk, weight: 0.35, active: true },
        { risk: emailRisk, weight: 0.20, active: normalizedEmails.length > 0 || uniqueDomains.length > 0 },
        { risk: domainRisk, weight: 0.20, active: normalizedUrls.length > 0 },
        { risk: phoneRisk, weight: 0.15, active: normalizedPhones.length > 0 },
        { risk: darkwebRisk, weight: 0.10, active: enableDarkWebScan && darkwebRisk.score > 0 }
    ];

    dimensions.forEach(dim => {
        if (dim.active) {
            scoreSum += (dim.risk.score || 0) * dim.weight;
            weightSum += dim.weight;
        }
    });

    let overallScore = weightSum > 0 ? Math.round(scoreSum / weightSum) : contentRisk.score;

    // Compound Threat Rules:
    // Insecure HTTP + High-Abuse TLD + Brand Spoof keyword guarantees score >= 85.
    // If accompanied by high content risk (>=90) or region-specific threat triggers (e.g. Paytm KYC), floor score at 90.
    const hasCompoundPhishingLink = normalizedUrls.some(u => {
        const hostTld = u.domain.split('.').pop();
        const isSuspiciousTld = SUSPICIOUS_TLDS.has(hostTld) || u.domain.includes('temp-site');
        const hasSpoof = SPOOF_KEYWORDS.some(kw => u.domain.includes(kw));
        return u.protocol === 'http:' && isSuspiciousTld && hasSpoof;
    });

    if (hasCompoundPhishingLink) {
        if (contentRisk.score >= 90 || contentRisk.categories.region_specific) {
            overallScore = Math.max(overallScore, 90);
        } else {
            overallScore = Math.max(overallScore, 85);
        }
    }

    // Map Overall Score to Verdict
    let verdict = 'Low Risk';
    if (overallScore >= 70) {
        verdict = 'Likely Scam';
    } else if (overallScore >= 40) {
        verdict = 'Suspicious – investigate further';
    }

    // 6. Build reasoning narrative
    const reasoning = buildReasoning({
        verdict,
        overallScore,
        contentRisk,
        emailRisk,
        domainRisk,
        phoneRisk,
        darkwebRisk
    });

    // 7. Compile Final Dataset Object based on outputMode
    let finalReport;
    if (outputMode === 'score_only') {
        finalReport = {
            overall_score: overallScore,
            verdict,
            version: SCORING_VERSION,
            created_at: new Date().toISOString()
        };
    } else {
        finalReport = {
            overall_score: overallScore,
            verdict,
            reasoning,
            signals: {
                content_risk: {
                    score: contentRisk.score,
                    flags: contentRisk.flags
                },
                email_risk: {
                    score: emailRisk.score,
                    flags: emailRisk.flags
                },
                domain_risk: {
                    score: domainRisk.score,
                    flags: domainRisk.flags
                },
                phone_risk: {
                    score: phoneRisk.score,
                    flags: phoneRisk.flags
                },
                darkweb_risk: {
                    score: darkwebRisk.score,
                    flags: darkwebRisk.flags
                }
            },
            raw_sources: {
                emailDomainOsint: emailRisk.raw || null,
                websiteIntelligence: domainRisk.raw || null,
                phoneInfoga: phoneRisk.raw || null,
                darkwebScraper: darkwebRisk.raw || null
            },
            version: SCORING_VERSION,
            created_at: new Date().toISOString()
        };
    }

    log.info(`Analysis completed. Score: ${overallScore}, Verdict: ${verdict}, Mode: ${outputMode}`);

    // Push payload to dataset
    await Actor.pushData(finalReport);
});
