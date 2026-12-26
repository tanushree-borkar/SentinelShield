
const express = require("express");
const path = require("path");
const fs = require("fs");
const PDFDocument = require("pdfkit");

const app = express();

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const LOG_FILE = path.join(__dirname, "security_logs.json");
const TEMP_LOG_FILE = LOG_FILE + ".tmp";

const MAX_REQUESTS = 10;
const WINDOW_MS = 60 * 1000;
const MAX_LOGS = 500;

const proxyHops = Number(process.env.TRUST_PROXY_HOPS || 0);

if (Number.isInteger(proxyHops) && proxyHops >= 1 && proxyHops <= 3) {
    app.set("trust proxy", proxyHops);
} else {
    app.set("trust proxy", false);
}

app.disable("x-powered-by");

// =====================================
// SECURITY HEADERS
// =====================================

app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy",
        "camera=(), microphone=(), geolocation=()");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-DNS-Prefetch-Control", "off");
    res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
    next();
});

// =====================================
// BODY PARSING
// =====================================

app.use(express.json({ limit: "100kb" }));
app.use(express.urlencoded({
    extended: false,
    limit: "100kb"
}));

// =====================================
// THREAT DETECTION
// =====================================

const patterns = [
    {
        type: "SQL Injection",
        regex: /('|")\s*(or|and)\s+.*=|union\s+select|drop\s+table|--/i
    },
    {
        type: "XSS",
        regex: /<\s*script|javascript:|onerror\s*=|onload\s*=/i
    },
    {
        type: "Local File Inclusion (LFI)",
        regex: /(?:file|php):\/\//i
    },
    {
        type: "Path Traversal",
        regex: /\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c)/i
    },
    {
        type: "Command Injection",
        regex: /;\s*(ls|cat|rm|whoami)\b|\|\||&&/i
    }
];

function inspectText(value) {
    const text = String(value ?? "");

    for (const pattern of patterns) {
        if (pattern.regex.test(text)) {
            return pattern.type;
        }
    }

    return null;
}

// =====================================
// CLIENT IP
// =====================================

function getClientIP(req) {
    return req.ip || req.socket.remoteAddress || "Unknown";
}

// =====================================
// FIXED SECURITY LOG STORAGE
// =====================================

function readLogs() {
    if (!fs.existsSync(LOG_FILE)) {
        return [];
    }

    try {
        const content = fs.readFileSync(LOG_FILE, "utf8").trim();

        if (!content) return [];

        // Normal JSON array
        try {
            const parsed = JSON.parse(content);

            if (Array.isArray(parsed)) {
                return parsed.slice(-MAX_LOGS);
            }
        } catch (error) {
            // Try recovering older mixed-format log files.
        }

        const recovered = [];

        // Recover old JSON array followed by appended JSON lines.
        const closingBracket = content.indexOf("]");

        if (content.startsWith("[") && closingBracket !== -1) {
            try {
                const oldArray = JSON.parse(
                    content.slice(0, closingBracket + 1)
                );

                if (Array.isArray(oldArray)) {
                    recovered.push(...oldArray);
                }

                const remaining = content
                    .slice(closingBracket + 1)
                    .trim();

                if (remaining) {
                    remaining.split(/\r?\n/).forEach(line => {
                        try {
                            const item = JSON.parse(line.trim());
                            if (item && typeof item === "object") {
                                recovered.push(item);
                            }
                        } catch (error) {
                            console.error("Skipped damaged log line.");
                        }
                    });
                }

                return recovered.slice(-MAX_LOGS);
            } catch (error) {
                console.error("Old log recovery failed:", error.message);
            }
        }

        // Recover newline-delimited JSON files.
        content.split(/\r?\n/).forEach(line => {
            try {
                const item = JSON.parse(line.trim());

                if (item && typeof item === "object") {
                    recovered.push(item);
                }
            } catch (error) {
                console.error("Skipped invalid log line.");
            }
        });

        return recovered.slice(-MAX_LOGS);

    } catch (error) {
        console.error("Log reading error:", error.message);
        return [];
    }
}

function saveLog(data) {
    const entry = {
        time: new Date().toISOString(),
        ip: data.ip || "Unknown",
        status: data.status || "UNKNOWN",
        method: data.method || "UNKNOWN",
        url: data.url || "/",
        threatType: data.threatType || "None",
        message: data.message || ""
    };

    try {
        const logs = readLogs();

        logs.push(entry);

        const recentLogs = logs.slice(-MAX_LOGS);

        // Write a valid JSON array every time.
        fs.writeFileSync(
            TEMP_LOG_FILE,
            JSON.stringify(recentLogs, null, 2),
            "utf8"
        );

        fs.renameSync(TEMP_LOG_FILE, LOG_FILE);

        console.log("SECURITY LOG SAVED:", entry.status, entry.ip);

    } catch (error) {
        console.error("Log saving error:", error.message);

        try {
            if (fs.existsSync(TEMP_LOG_FILE)) {
                fs.unlinkSync(TEMP_LOG_FILE);
            }
        } catch (cleanupError) {
            console.error("Temporary log cleanup failed.");
        }
    }

    return entry;
}

// =====================================
// RATE LIMITING
// =====================================

const requestLimits = new Map();

function rateLimitScan(req, res, next) {
    const ip = getClientIP(req);
    const now = Date.now();

    let record = requestLimits.get(ip);

    if (!record || now - record.startTime >= WINDOW_MS) {
        record = {
            startTime: now,
            count: 0
        };
    }

    record.count++;
    requestLimits.set(ip, record);

    const remaining = Math.max(0, MAX_REQUESTS - record.count);

    const resetSeconds = Math.ceil(
        (record.startTime + WINDOW_MS - now) / 1000
    );

    res.setHeader("X-RateLimit-Limit", MAX_REQUESTS);
    res.setHeader("X-RateLimit-Remaining", remaining);
    res.setHeader("X-RateLimit-Reset", resetSeconds);

    if (record.count > MAX_REQUESTS) {
        res.setHeader("Retry-After", Math.max(1, resetSeconds));

        saveLog({
            ip,
            status: "RATE_LIMITED",
            method: req.method,
            url: req.originalUrl,
            message: "Too many scan requests."
        });

        return res.status(429).json({
            status: "RATE_LIMITED",
            message: "Too many scan requests. Please wait and try again."
        });
    }

    next();
}

// =====================================
// GLOBAL HTTP INSPECTION
// =====================================

app.use((req, res, next) => {
    const ignoredRoutes = [
        "/",
        "/scan",
        "/api/health",
        "/api/logs",
        "/api/ip-stats",
        "/api/report.pdf"
    ];

    if (ignoredRoutes.includes(req.path)) {
        return next();
    }

    if (path.extname(req.path)) {
        return next();
    }

    const inspectedData = [
        req.originalUrl,
        JSON.stringify(req.body || {}),
        JSON.stringify(req.headers || {})
    ].join(" ");

    const threat = inspectText(inspectedData);

    if (threat) {
        saveLog({
            ip: getClientIP(req),
            status: "BLOCKED",
            method: req.method,
            url: req.originalUrl,
            threatType: threat,
            message: "Suspicious HTTP request blocked."
        });

        return res.status(403).json({
            status: "BLOCKED",
            category: threat,
            message: "Suspicious HTTP request blocked."
        });
    }

    next();
});

// =====================================
// DASHBOARD
// =====================================

app.use(express.static(PUBLIC_DIR));

app.get("/", (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

// =====================================
// HEALTH API
// =====================================

app.get("/api/health", (req, res) => {
    res.json({
        status: "ONLINE",
        application: "SentinelShield",
        timestamp: new Date().toISOString()
    });
});

// =====================================
// REQUEST SCANNER
// =====================================

app.post("/scan", rateLimitScan, (req, res) => {
    const data = req.body;

    if (
        !data ||
        typeof data !== "object" ||
        Array.isArray(data) ||
        typeof data.request !== "string" ||
        typeof (data.method ?? "GET") !== "string" ||
        typeof (data.url ?? "/") !== "string" ||
        typeof (data.body ?? "") !== "string" ||
        !data.headers ||
        typeof data.headers !== "object" ||
        Array.isArray(data.headers)
    ) {
        return res.status(400).json({
            status: "ERROR",
            message: "Please enter valid scan data."
        });
    }

    if (
        data.request.length > 20000 ||
        data.url.length > 4000 ||
        data.body.length > 20000
    ) {
        return res.status(400).json({
            status: "ERROR",
            message: "Scan input exceeds the allowed size."
        });
    }

    const method = data.method || "GET";
    const url = data.url || "/";
    const headers = data.headers || {};
    const body = data.body || "";

    const inspectedData = [
        data.request,
        method,
        url,
        JSON.stringify(headers),
        body
    ].join(" ");

    const threat = inspectText(inspectedData);

    const result = {
        ip: getClientIP(req),
        status: threat ? "BLOCKED" : "SAFE",
        method,
        url,
        threatType: threat || "None",
        message: threat
            ? "Suspicious request detected and blocked."
            : "No known suspicious pattern detected."
    };

    saveLog(result);

    res.status(threat ? 403 : 200).json({
        status: result.status,
        category: result.threatType,
        method: result.method,
        url: result.url,
        message: result.message,
        timestamp: new Date().toISOString()
    });
});

// =====================================
// SECURITY LOGS API
// =====================================

app.get("/api/logs", (req, res) => {
    const logs = readLogs();

    res.json(logs.slice().reverse().slice(0, 200));
});

// =====================================
// IP MONITORING API
// =====================================

app.get("/api/ip-stats", (req, res) => {
    const logs = readLogs();
    const ipMap = {};

    for (const log of logs) {
        const ip = log.ip || "Unknown";

        if (!ipMap[ip]) {
            ipMap[ip] = {
                ip,
                totalRequests: 0,
                safeRequests: 0,
                blockedRequests: 0,
                rateLimited: 0,
                lastSeen: log.time || null
            };
        }

        const item = ipMap[ip];

        item.totalRequests++;

        if (log.status === "SAFE") item.safeRequests++;
        if (log.status === "BLOCKED") item.blockedRequests++;
        if (log.status === "RATE_LIMITED") item.rateLimited++;

        if (log.time && (!item.lastSeen || log.time > item.lastSeen)) {
            item.lastSeen = log.time;
        }
    }

    res.json({
        status: "success",
        totalIPs: Object.keys(ipMap).length,
        data: Object.values(ipMap)
    });
});

// =====================================
// PDF REPORT
// =====================================

app.get("/api/report.pdf", (req, res) => {
    try {
        const logs = readLogs();

        const total = logs.length;
        const safe = logs.filter(log => log.status === "SAFE").length;
        const blocked = logs.filter(log => log.status === "BLOCKED").length;
        const rateLimited = logs.filter(
            log => log.status === "RATE_LIMITED"
        ).length;

        const doc = new PDFDocument({
            size: "A4",
            margin: 45,
            bufferPages: true
        });

        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
            "Content-Disposition",
            "attachment; filename=SentinelShield_Security_Report.pdf"
        );

        doc.pipe(res);

        const green = "#087f68";

        doc.rect(0, 0, 595, 842).fill("#101b2d");

        doc.fillColor("#42e6b5")
            .fontSize(30)
            .text("SENTINELSHIELD", 50, 190, { align: "center" });

        doc.fillColor("#ffffff")
            .fontSize(15)
            .text("SECURITY OPERATIONS CENTER", { align: "center" });

        doc.moveDown(3);

        doc.fontSize(13)
            .text("Intrusion Detection & Web Protection System", {
                align: "center"
            });

        doc.moveDown(2);

        doc.fontSize(12)
            .text("Project Developer: Tanushree Sachin Borkar", {
                align: "center"
            });

        doc.moveDown();

        doc.fontSize(10)
            .text("Generated: " + new Date().toLocaleString(), {
                align: "center"
            });

        doc.addPage();

        function heading(title) {
            doc.moveDown(0.8);
            doc.fillColor(green).fontSize(16).text(title);
            doc.moveDown(0.5);
            doc.fillColor("#222222");
        }

        heading("1. Security Overview");

        doc.fontSize(11);
        doc.text("Total Logged Events: " + total);
        doc.text("Safe Requests: " + safe);
        doc.text("Blocked Requests: " + blocked);
        doc.text("Rate Limited Requests: " + rateLimited);

        heading("2. Threat Detection Categories");

        for (const pattern of patterns) {
            const count = logs.filter(
                log => log.threatType === pattern.type
            ).length;

            doc.fontSize(11).text(pattern.type + ": " + count);
        }

        heading("3. System Features");

        [
            "Request Scanner",
            "HTTP Request Inspection",
            "SQL Injection Pattern Detection",
            "Cross-Site Scripting Pattern Detection",
            "Local File Inclusion Pattern Detection",
            "Path Traversal Pattern Detection",
            "Command Injection Pattern Detection",
            "IP Monitoring",
            "Security Logs",
            "Rate Limiting",
            "Security Response Headers",
            "PDF and CSV Reporting"
        ].forEach(feature => {
            doc.fontSize(10).text("- " + feature);
        });

        heading("4. Recent Security Events");

        const recent = logs.slice(-40).reverse();

        if (recent.length === 0) {
            doc.fontSize(10).text("No security events recorded.");
        }

        for (const log of recent) {
            if (doc.y > 730) {
                doc.addPage();
            }

            doc.fontSize(8).text(
                `${log.time || ""} | ${log.ip || "Unknown"} | ` +
                `${log.status || ""} | ${log.threatType || "None"}`
            );

            doc.text(`${log.method || ""} ${log.url || ""}`);
            doc.moveDown(0.4);
        }

        heading("5. Project Limitations");

        doc.fontSize(10).text(
            "SentinelShield is an educational prototype that uses " +
            "pattern-based detection. It cannot guarantee detection " +
            "of every attack. Its in-memory rate limiter is suitable " +
            "for demonstration and does not provide distributed " +
            "rate limiting across multiple server instances. " +
            "Local file logs on ephemeral hosting may not survive restarts."
        );

        heading("6. Future Improvements");

        doc.fontSize(10).text(
            "Future improvements may include advanced detection, " +
            "centralized logging, distributed rate limiting, " +
            "automated security testing and professional security review."
        );

        const range = doc.bufferedPageRange();

        for (let i = 0; i < range.count; i++) {
            doc.switchToPage(range.start + i);

            doc.fontSize(8)
                .fillColor("#777777")
                .text(
                    `SentinelShield | Page ${i + 1} of ${range.count}`,
                    45,
                    805,
                    {
                        width: 505,
                        align: "center",
                        lineBreak: false
                    }
                );
        }

        doc.end();

    } catch (error) {
        console.error("PDF generation error:", error.message);

        if (!res.headersSent) {
            res.status(500).json({
                status: "ERROR",
                message: "Could not generate PDF report."
            });
        }
    }
});

// =====================================
// ERROR HANDLER
// =====================================

app.use((err, req, res, next) => {
    console.error("Server error:", err.message);

    if (res.headersSent) {
        return next(err);
    }

    res.status(err.status || 500).json({
        status: "ERROR",
        message: err.status === 413
            ? "Request body is too large."
            : "Internal server error."
    });
});

// =====================================
// 404 HANDLER
// =====================================

app.use((req, res) => {
    res.status(404).json({
        status: "NOT FOUND",
        message: "Requested route does not exist."
    });
});

// =====================================
// START SERVER
// =====================================

app.listen(PORT, () => {
    console.log("================================");
    console.log("SENTINELSHIELD SERVER");
    console.log("================================");
    console.log("Dashboard: http://localhost:" + PORT);
    console.log("Request Scanner: Enabled");
    console.log("HTTP Inspection: Enabled");
    console.log("Threat Detection: Enabled");
    console.log("Rate Limit: 10 requests per minute");
    console.log("Security Logs: Enabled");
    console.log("IP Monitoring: Enabled");
    console.log("Security Headers: Enabled");
    console.log("Input Validation: Enabled");
    console.log("PDF Report: Enabled");
    console.log("================================");
});
