
"use strict";

/* =========================================
   SENTINELSHIELD - ADVANCED SOC DASHBOARD
========================================= */

let logs = [];
let scanInProgress = false;
let refreshInProgress = false;

const API = {
    scan: "/scan",
    logs: "/api/logs",
    health: "/api/health",
    ipStats: "/api/ip-stats",
    report: "/api/report.pdf"
};

const categories = [
    "SQL Injection",
    "XSS",
    "Local File Inclusion (LFI)",
    "Path Traversal",
    "Command Injection"
];

/* =====================================
   COMMON FUNCTIONS
===================================== */

function getElement(id) {
    return document.getElementById(id);
}

function setText(id, value) {
    const element = getElement(id);
    if (element) {
        element.textContent = String(value ?? "");
    }
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function getCategory(log) {
    return log?.category ||
        log?.threatType ||
        log?.threat_type ||
        "None";
}

function getLogsArray(data) {
    if (Array.isArray(data)) return data;
    if (Array.isArray(data?.logs)) return data.logs;
    if (Array.isArray(data?.data)) return data.data;
    return [];
}

/* =====================================
   API REQUEST
   Handles SAFE, BLOCKED AND RATE LIMITED
===================================== */

async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
        cache: "no-store",
        ...options
    });

    let data;

    try {
        data = await response.json();
    } catch {
        throw new Error("Invalid server response.");
    }

    if (Array.isArray(data)) {
        if (!response.ok) {
            throw new Error("Server request failed: " + response.status);
        }

        return data;
    }

    const status = String(data?.status || "").toUpperCase();

    // These are expected scanner results, not frontend errors.
    if (
        url === API.scan &&
        (
            (response.status === 403 && status === "BLOCKED") ||
            (response.status === 429 && status === "RATE_LIMITED") ||
            (response.status === 400 && status === "ERROR")
        )
    ) {
        return {
            ...data,
            httpCode: response.status
        };
    }

    if (!response.ok) {
        throw new Error(
            data?.message ||
            data?.error ||
            "Server request failed: " + response.status
        );
    }

    return {
        ...data,
        httpCode: response.status
    };
}

/* =====================================
   SCAN RESULT DISPLAY
===================================== */

function showResult(elementId, data) {
    const element = getElement(elementId);

    if (!element) return;

    const status = String(
        data.status || "UNKNOWN"
    ).toUpperCase();

    const category = getCategory(data);

    const message = data.message || "Scan completed.";

    const timestamp =
        data.timestamp || new Date().toISOString();

    element.innerHTML = `
        <div class="scan-result">
            <h3>${escapeHTML(status)}</h3>

            <p>
                <strong>HTTP:</strong>
                ${escapeHTML(data.httpCode ?? "N/A")}
            </p>

            <p>
                <strong>Category:</strong>
                ${escapeHTML(category)}
            </p>

            <p>
                <strong>Message:</strong>
                ${escapeHTML(message)}
            </p>

            <p>
                <strong>Time:</strong>
                ${escapeHTML(timestamp)}
            </p>
        </div>
    `;
}

/* =====================================
   REQUEST SCANNER
===================================== */

async function scanRequest() {
    if (scanInProgress) return;

    const input = getElement("requestInput");
    const result = getElement("result");

    if (!input || !result) return;

    const request = input.value.trim();

    if (!request) {
        result.textContent = "Please enter text to scan.";
        return;
    }

    scanInProgress = true;
    result.textContent = "Scanning request...";

    try {
        const data = await apiRequest(API.scan, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                request,
                method: "GET",
                url: "/scanner",
                headers: {},
                body: ""
            })
        });

        showResult("result", data);

        await refreshDashboard();

    } catch (error) {
        result.textContent = "Scan Error: " + error.message;

        console.error("Scanner error:", error);

    } finally {
        scanInProgress = false;
    }
}

/* =====================================
   HTTP REQUEST INSPECTOR
===================================== */

async function inspectRequest() {
    const result = getElement("inspectionResult");

    if (!result) return;

    const method =
        getElement("httpMethod")?.value || "GET";

    const url =
        getElement("requestURL")?.value.trim() || "";

    const rawHeaders =
        getElement("requestHeaders")?.value.trim() || "";

    const body =
        getElement("requestBody")?.value || "";

    if (!url && !rawHeaders && !body.trim()) {
        result.textContent =
            "Please enter request URL, headers or body.";

        return;
    }

    let headers = {};

    if (rawHeaders) {
        try {
            headers = JSON.parse(rawHeaders);

            if (
                typeof headers !== "object" ||
                headers === null ||
                Array.isArray(headers)
            ) {
                throw new Error("Invalid headers");
            }

        } catch {
            result.textContent =
                "Invalid headers. Enter headers in JSON format.";

            return;
        }
    }

    const combinedRequest = [
        url,
        JSON.stringify(headers),
        body
    ].filter(Boolean).join(" ");

    result.textContent = "Inspecting HTTP request...";

    try {
        const data = await apiRequest(API.scan, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                request: combinedRequest,
                method,
                url: url || "/inspector",
                headers,
                body
            })
        });

        showResult("inspectionResult", data);

        await refreshDashboard();

    } catch (error) {
        result.textContent =
            "Inspection Error: " + error.message;

        console.error("Inspection error:", error);
    }
}

/* =====================================
   SECURITY LOGS
===================================== */

async function loadSavedLogs() {
    const container = getElement("logList");

    try {
        if (container && logs.length === 0) {
            container.textContent = "Loading security logs...";
        }

        const data = await apiRequest(API.logs);

        logs = getLogsArray(data);

        displayLogs();

        return logs;

    } catch (error) {
        console.error("Log loading error:", error);

        if (container) {
            container.textContent =
                "Unable to load security logs: " + error.message;
        }

        return [];
    }
}

function displayLogs() {
    const container = getElement("logList");

    if (!container) return;

    if (!logs.length) {
        container.innerHTML =
            "<p>No security logs available.</p>";

        return;
    }

    container.innerHTML = `
        <table>
            <thead>
                <tr>
                    <th>Status</th>
                    <th>Category</th>
                    <th>IP Address</th>
                    <th>Method</th>
                    <th>URL</th>
                    <th>Time</th>
                    <th>Message</th>
                </tr>
            </thead>

            <tbody>
                ${logs.map(log => `
                    <tr>
                        <td>${escapeHTML(log.status || "UNKNOWN")}</td>
                        <td>${escapeHTML(getCategory(log))}</td>
                        <td>${escapeHTML(log.ip || "Unknown")}</td>
                        <td>${escapeHTML(log.method || "N/A")}</td>
                        <td>${escapeHTML(log.url || "N/A")}</td>
                        <td>${escapeHTML(log.time || log.timestamp || "N/A")}</td>
                        <td>${escapeHTML(log.message || "No message")}</td>
                    </tr>
                `).join("")}
            </tbody>
        </table>
    `;
}

/* =====================================
   DASHBOARD STATISTICS
===================================== */

async function loadDashboardStats() {
    try {
        const data = await apiRequest(API.logs);

        const allLogs = getLogsArray(data);

        const blocked = allLogs.filter(log =>
            String(log.status).toUpperCase() === "BLOCKED"
        ).length;

        const safe = allLogs.filter(log =>
            String(log.status).toUpperCase() === "SAFE"
        ).length;

        const limited = allLogs.filter(log =>
            ["RATE_LIMITED", "RATE LIMITED"].includes(
                String(log.status).toUpperCase()
            )
        ).length;

        setText("totalRequests", allLogs.length);
        setText("threats", blocked + limited);
        setText("blocked", blocked);
        setText("safeRequests", safe);

        const counts = {};

        categories.forEach(category => {
            counts[category] = 0;
        });

        allLogs.forEach(log => {
            const category = getCategory(log);

            if (
                Object.prototype.hasOwnProperty.call(counts, category) &&
                String(log.status).toUpperCase() === "BLOCKED"
            ) {
                counts[category]++;
            }
        });

        setText("sqlCount", counts["SQL Injection"]);
        setText("xssCount", counts["XSS"]);
        setText("lfiCount", counts["Local File Inclusion (LFI)"]);
        setText("pathCount", counts["Path Traversal"]);
        setText("commandCount", counts["Command Injection"]);

        updateThreatChart(counts);

        updateSecurityAlert(blocked, limited);

    } catch (error) {
        console.error("Dashboard statistics error:", error);
    }
}

/* =====================================
   THREAT DISTRIBUTION CHART
===================================== */

function updateThreatChart(counts) {
    const chart = getElement("threatChart");

    if (!chart) return;

    const max = Math.max(
        1,
        ...categories.map(category => counts[category] || 0)
    );

    chart.innerHTML = categories.map(category => {
        const value = counts[category] || 0;

        const percentage = (value / max) * 100;

        return `
            <div class="chart-item">
                <p>
                    ${escapeHTML(category)}
                    <strong>${value}</strong>
                </p>

                <div class="chart-track">
                    <div
                        class="chart-bar"
                        style="width:${percentage}%">
                    </div>
                </div>
            </div>
        `;
    }).join("");
}

/* =====================================
   SECURITY ALERT
===================================== */

function updateSecurityAlert(blocked, limited) {
    setText(
        "alertStatus",
        blocked || limited
            ? "SECURITY EVENTS DETECTED"
            : "SYSTEM NORMAL"
    );

    setText(
        "alertMessage",
        `${blocked} blocked events and ${limited} rate-limit events recorded.`
    );
}

/* =====================================
   IP MONITORING
===================================== */

async function loadIPStats() {
    try {
        const data = await apiRequest(API.ipStats);

        const ipData = Array.isArray(data.data)
            ? data.data
            : [];

        setText(
            "totalIPs",
            data.totalIPs ?? ipData.length
        );

        setText(
            "ipTotalRequests",
            ipData.reduce(
                (sum, item) =>
                    sum + Number(item.totalRequests || 0),
                0
            )
        );

        setText(
            "ipSafeRequests",
            ipData.reduce(
                (sum, item) =>
                    sum + Number(item.safeRequests || 0),
                0
            )
        );

        setText(
            "ipBlockedRequests",
            ipData.reduce(
                (sum, item) =>
                    sum + Number(item.blockedRequests || 0),
                0
            )
        );

        const container = getElement("ipList");

        if (!container) return;

        if (!ipData.length) {
            container.innerHTML =
                "<p>No IP monitoring data available.</p>";

            setText("ipStatus", "No IP activity recorded.");

            return;
        }

        container.innerHTML = `
            <table>
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Total</th>
                        <th>Safe</th>
                        <th>Blocked</th>
                        <th>Rate Limited</th>
                        <th>Last Seen</th>
                    </tr>
                </thead>

                <tbody>
                    ${ipData.map(item => `
                        <tr>
                            <td>${escapeHTML(item.ip || "Unknown")}</td>
                            <td>${escapeHTML(item.totalRequests ?? 0)}</td>
                            <td>${escapeHTML(item.safeRequests ?? 0)}</td>
                            <td>${escapeHTML(item.blockedRequests ?? 0)}</td>
                            <td>${escapeHTML(item.rateLimited ?? 0)}</td>
                            <td>${escapeHTML(item.lastSeen || "N/A")}</td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        `;

        setText("ipStatus", "IP monitoring updated.");

    } catch (error) {
        console.error("IP monitoring error:", error);

        setText(
            "ipStatus",
            "IP monitoring unavailable: " + error.message
        );
    }
}

/* =====================================
   BACKEND HEALTH MONITOR
===================================== */

async function checkServerHealth() {
    try {
        const data = await apiRequest(API.health);

        const status = String(
            data.status || "UNKNOWN"
        ).toUpperCase();

        setText("backendStatus", status);
        setText("systemStatus", status);

    } catch (error) {
        setText("backendStatus", "OFFLINE");
        setText("systemStatus", "OFFLINE");

        console.error("Backend health error:", error);
    }
}

/* =====================================
   CSV EXPORT
===================================== */

function exportSecurityReport() {
    if (!logs.length) {
        alert("No security logs available to export.");
        return;
    }

    const headers = [
        "Time",
        "IP",
        "Status",
        "Method",
        "URL",
        "Threat Type",
        "Message"
    ];

    const quote = value =>
        `"${String(value ?? "").replace(/"/g, '""')}"`;

    const rows = [
        headers.map(quote).join(","),

        ...logs.map(log => [
            log.time || log.timestamp,
            log.ip,
            log.status,
            log.method,
            log.url,
            getCategory(log),
            log.message
        ].map(quote).join(","))
    ];

    const blob = new Blob(
        ["\uFEFF" + rows.join("\r\n")],
        { type: "text/csv;charset=utf-8;" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;
    link.download = "SentinelShield_Security_Logs.csv";

    document.body.appendChild(link);

    link.click();

    link.remove();

    URL.revokeObjectURL(url);
}

/* =====================================
   PDF REPORT
===================================== */

function downloadPDFReport() {
    window.location.href = API.report;
}

/* =====================================
   REFRESH ALL DASHBOARD DATA
===================================== */

async function refreshDashboard() {
    if (refreshInProgress) return;

    refreshInProgress = true;

    try {
        await Promise.allSettled([
            loadSavedLogs(),
            loadDashboardStats(),
            loadIPStats(),
            checkServerHealth()
        ]);

    } finally {
        refreshInProgress = false;
    }
}

/* =====================================
   LIVE CLOCK AND AUTO REFRESH
===================================== */

document.addEventListener("DOMContentLoaded", () => {

    refreshDashboard();

    setInterval(refreshDashboard, 5000);

    function updateClock() {
        const clock = getElement("liveClock");

        if (clock) {
            clock.textContent = new Date().toLocaleString();
        }
    }

    updateClock();

    setInterval(updateClock, 1000);

    console.log("SENTINELSHIELD ADVANCED SOC INITIALIZED");
});

/* =====================================
   GLOBAL FUNCTIONS FOR HTML BUTTONS
===================================== */

window.scanRequest = scanRequest;
window.inspectRequest = inspectRequest;
window.loadSavedLogs = loadSavedLogs;
window.loadDashboardStats = loadDashboardStats;
window.loadIPStats = loadIPStats;
window.refreshDashboard = refreshDashboard;
window.exportSecurityReport = exportSecurityReport;
window.downloadPDFReport = downloadPDFReport;
