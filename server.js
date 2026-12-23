
const express = require("express");
const path = require("path");
const fs = require("fs");
const PDFDocument = require("pdfkit");

const app = express();
const PORT = 3000;

const PUBLIC_DIR = path.join(__dirname, "public");
const LOG_FILE = path.join(__dirname, "security_logs.json");

app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));

// ==========================================
// SECURITY HEADERS
// ==========================================

app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Cache-Control", "no-store");
    next();
});

// ==========================================
// LOG MANAGEMENT
// ==========================================

function readLogs() {
    try {
        if (!fs.existsSync(LOG_FILE)) {
            fs.writeFileSync(LOG_FILE, "[]", "utf8");
        }

        const data = JSON.parse(fs.readFileSync(LOG_FILE, "utf8"));
        return Array.isArray(data) ? data : [];
    } catch (error) {
        console.error("Log read error:", error.message);
        return [];
    }
}

function saveLog(log) {
    try {
        const logs = readLogs();

        logs.push(log);

        // Keep the latest 5000 records.
        const recentLogs = logs.slice(-5000);

        fs.writeFileSync(
            LOG_FILE,
            JSON.stringify(recentLogs, null, 2),
            "utf8"
        );
    } catch (error) {
        console.error("Log save error:", error.message);
    }
}

function getClientIP(req) {
    return req.socket.remoteAddress || "Unknown";
}

// ==========================================
// THREAT DETECTION ENGINE
// ==========================================

const detectionPatterns = [
    {
        category: "SQL Injection",
        patterns: [
            /'\s*OR\s+['"]?\w+['"]?\s*=\s*['"]?\w+/i,
            /"\s*OR\s+["']?\w+["']?\s*=\s*["']?\w+/i,
            /\bUNION\s+SELECT\b/i,
            /\bSLEEP\s*\(\s*\d+\s*\)/i,
            /\bWAITFOR\s+DELAY\b/i,
            /;\s*(DROP|DELETE|UPDATE|INSERT)\s+/i
        ]
    },
    {
        category: "XSS",
        patterns: [
            /<\s*script\b/i,
            /javascript\s*:/i,
            /\bonerror\s*=/i,
            /\bonload\s*=/i,
            /<\s*iframe\b/i
        ]
    },
    {
        category: "Local File Inclusion (LFI)",
        patterns: [
            /\.\.\/.*\.(php|txt|log|ini|conf)/i,
            /php:\/\/input/i,
            /php:\/\/filter/i,
            /\/etc\/passwd/i
        ]
    },
    {
        category: "Path Traversal",
        patterns: [
            /\.\.\/\.\.\//i,
            /\.\.\\\.\.\\/i,
            /%2e%2e%2f/i,
            /%2e%2e%5c/i
        ]
    },
    {
        category: "Command Injection",
        patterns: [
            /;\s*(whoami|ipconfig|ifconfig|ping)\b/i,
            /\|\s*(whoami|ipconfig|ifconfig|ping)\b/i,
            /\$\(\s*(whoami|id|uname)\s*\)/i
        ]
    }
];

function inspectText(value) {
    const text = String(value ?? "");

    for (const rule of detectionPatterns) {
        for (const pattern of rule.patterns) {
            if (pattern.test(text)) {
                return {
                    status: "BLOCKED",
                    category: rule.category,
                    message: "Suspicious request pattern detected."
                };
            }
        }
    }

    return {
        status: "SAFE",
        category: "None",
        message: "No known suspicious pattern detected."
    };
}

// ==========================================
// GLOBAL REQUEST INSPECTION
// ==========================================

app.use((req, res, next) => {
    const ignoredPaths = [
        "/scan",
        "/api/logs",
        "/api/ip-stats",
        "/api/report.pdf",
        "/api/health"
    ];

    if (
        ignoredPaths.includes(req.path) ||
        req.path.startsWith("/favicon")
    ) {
        return next();
    }

    let inspectedValue = req.originalUrl;

    try {
        inspectedValue = decodeURIComponent(inspectedValue);
    } catch (error) {
        // Keep original URL if decoding fails.
    }

    const result = inspectText(inspectedValue);

    if (result.status === "BLOCKED") {
        saveLog({
            time: new Date().toISOString(),
            ip: getClientIP(req),
            status: "BLOCKED",
            method: req.method,
            url: req.originalUrl,
            threatType: result.category,
            message: result.message
        });

        return res.status(403).json({
            status: "BLOCKED",
            category: result.category,
            message: "Suspicious HTTP request blocked."
        });
    }

    next();
});

// ==========================================
// DASHBOARD
// ==========================================

app.use(express.static(PUBLIC_DIR));

app.get("/", (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/api/health", (req, res) => {
    res.json({
        status: "ONLINE",
        application: "SentinelShield",
        timestamp: new Date().toISOString()
    });
});

// ==========================================
// SCAN RATE LIMIT
// ==========================================

const rateLimitStore = new Map();

const RATE_LIMIT = 10;
const RATE_WINDOW = 60 * 1000;

function scanRateLimit(req, res, next) {
    const ip = getClientIP(req);
    const now = Date.now();

    let record = rateLimitStore.get(ip);

    if (!record || now - record.startTime >= RATE_WINDOW) {
        record = {
            count: 0,
            startTime: now
        };
    }

    record.count++;

    rateLimitStore.set(ip, record);

    if (record.count > RATE_LIMIT) {
        saveLog({
            time: new Date().toISOString(),
            ip,
            status: "RATE LIMITED",
            method: req.method,
            url: req.originalUrl,
            threatType: "Rate Limit",
            message: "Scan request limit exceeded."
        });

        return res.status(429).json({
            status: "RATE LIMITED",
            message: "Too many scan requests. Please wait and try again."
        });
    }

    next();
}

// ==========================================
// REQUEST SCANNER
// ==========================================

app.post("/scan", scanRateLimit, (req, res) => {
    const {
        request,
        input,
        method = "GET",
        url = "/scanner",
        headers = {},
        body = ""
    } = req.body || {};

    const scanInput = request ?? input;

    if (
        typeof scanInput !== "string" ||
        scanInput.trim().length === 0
    ) {
        return res.status(400).json({
            status: "ERROR",
            message: "Please enter valid text to scan."
        });
    }

    if (scanInput.length > 20000) {
        return res.status(413).json({
            status: "ERROR",
            message: "Input is too large to scan."
        });
    }

    const combinedInput = [
        scanInput,
        String(url),
        JSON.stringify(headers),
        String(body)
    ].join(" ");

    const result = inspectText(combinedInput);

    const log = {
        time: new Date().toISOString(),
        ip: getClientIP(req),
        status: result.status,
        method: String(method).slice(0, 20),
        url: String(url).slice(0, 500),
        threatType: result.category,
        message: result.message
    };

    saveLog(log);

    res.json({
        status: result.status,
        category: result.category,
        message: result.message,
        timestamp: log.time
    });
});

// ==========================================
// SECURITY LOGS API
// ==========================================

app.get("/api/logs", (req, res) => {
    const logs = readLogs();

    res.json({
        status: "success",
        total: logs.length,
        logs: logs.slice(-200).reverse()
    });
});

// ==========================================
// IP MONITORING API
// ==========================================

app.get("/api/ip-stats", (req, res) => {
    const logs = readLogs();
    const ipMap = new Map();

    for (const log of logs) {
        const ip = log.ip || "Unknown";

        if (!ipMap.has(ip)) {
            ipMap.set(ip, {
                ip,
                totalRequests: 0,
                safeRequests: 0,
                blockedRequests: 0,
                rateLimited: 0,
                lastSeen: log.time || null
            });
        }

        const item = ipMap.get(ip);

        item.totalRequests++;

        if (log.status === "SAFE") {
            item.safeRequests++;
        }

        if (log.status === "BLOCKED") {
            item.blockedRequests++;
        }

        if (log.status === "RATE LIMITED") {
            item.rateLimited++;
        }

        if (
            !item.lastSeen ||
            new Date(log.time) > new Date(item.lastSeen)
        ) {
            item.lastSeen = log.time;
        }
    }

    const data = Array.from(ipMap.values());

    res.json({
        status: "success",
        totalIPs: data.length,
        data
    });
});

// ==========================================
// PDF SECURITY REPORT
// ==========================================

app.get("/api/report.pdf", (req, res) => {
    try {
        const logs = readLogs();

        res.setHeader(
            "Content-Type",
            "application/pdf"
        );

        res.setHeader(
            "Content-Disposition",
            'attachment; filename="SentinelShield_Security_Report.pdf"'
        );

        const doc = new PDFDocument({
            margin: 45,
            size: "A4"
        });

        doc.pipe(res);

        doc.fontSize(22)
            .fillColor("#087f66")
            .text("SENTINELSHIELD", {
                align: "center"
            });

        doc.moveDown(0.5);

        doc.fontSize(13)
            .fillColor("#333333")
            .text("Security Operations Report", {
                align: "center"
            });

        doc.moveDown();

        doc.fontSize(10)
            .fillColor("#333333")
            .text(
                `Generated: ${new Date().toLocaleString()}`
            );

        doc.text("Project Developer: Tanushree Sachin Borkar");

        doc.moveDown();

        const safe = logs.filter(
            log => log.status === "SAFE"
        ).length;

        const blocked = logs.filter(
            log => log.status === "BLOCKED"
        ).length;

        const limited = logs.filter(
            log => log.status === "RATE LIMITED"
        ).length;

        doc.fontSize(14)
            .fillColor("#087f66")
            .text("Security Summary");

        doc.moveDown(0.5);

        doc.fontSize(11)
            .fillColor("#222222")
            .text(`Total Requests: ${logs.length}`)
            .text(`Safe Requests: ${safe}`)
            .text(`Blocked Requests: ${blocked}`)
            .text(`Rate Limited Requests: ${limited}`);

        doc.moveDown();

        doc.fontSize(14)
            .fillColor("#087f66")
            .text("Recent Security Logs");

        doc.moveDown(0.5);

        const recentLogs = logs.slice(-100).reverse();

        if (recentLogs.length === 0) {
            doc.fontSize(10)
                .fillColor("#555555")
                .text("No security logs available.");
        }

        for (const log of recentLogs) {
            if (doc.y > 720) {
                doc.addPage();
            }

            doc.fontSize(9)
                .fillColor("#222222")
                .text(`Time: ${log.time || "N/A"}`)
                .text(`IP: ${log.ip || "Unknown"}`)
                .text(`Status: ${log.status || "N/A"}`)
                .text(`Method: ${log.method || "N/A"}`)
                .text(`URL: ${log.url || "N/A"}`)
                .text(`Threat: ${log.threatType || "None"}`)
                .text(`Message: ${log.message || "N/A"}`);

            doc.moveDown(0.7);
        }

        doc.end();

    } catch (error) {
        console.error("PDF error:", error.message);

        if (!res.headersSent) {
            res.status(500).json({
                status: "ERROR",
                message: "Unable to generate security report."
            });
        }
    }
});

// ==========================================
// ERROR HANDLER
// ==========================================

app.use((err, req, res, next) => {
    console.error("Server error:", err.message);

    res.status(err.status || 500).json({
        status: "ERROR",
        message: "An unexpected server error occurred."
    });
});

// ==========================================
// 404 HANDLER
// ==========================================

app.use((req, res) => {
    res.status(404).json({
        status: "NOT FOUND",
        message: "Requested route does not exist."
    });
});

// ==========================================
// START SERVER
// ==========================================

app.listen(PORT, () => {
    console.log("================================");
    console.log("SENTINELSHIELD SERVER");
    console.log("================================");
    console.log(`Dashboard: http://localhost:${PORT}`);
    console.log("Rate Limit: 10 requests per minute");
    console.log("Persistent Logs: Enabled");
    console.log("PDF Report: Enabled");
    console.log("IP Monitoring: Enabled");
    console.log("Security Headers: Enabled");
    console.log("================================");
});
