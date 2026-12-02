/**
 * SentinelAI NIDS — Interactive Cybersecurity SOC Dashboard Controller
 * Connects all UI buttons, live polling, Plotly charts, ML lab, alerts, logs, and CSV exports.
 */

let pollTimer = null;
let lastKnownAlertId = 0;
let cachedOverview = null;

const PLOTLY_DARK_LAYOUT = {
    paper_bgcolor: "rgba(0,0,0,0)",
    plot_bgcolor: "rgba(9,17,32,0.55)",
    font: { color: "#cbd5e1", family: "Inter, sans-serif", size: 11 },
    margin: { t: 24, r: 18, b: 38, l: 44 },
    xaxis: { gridcolor: "rgba(148,163,184,0.10)", zerolinecolor: "rgba(148,163,184,0.15)" },
    yaxis: { gridcolor: "rgba(148,163,184,0.10)", zerolinecolor: "rgba(148,163,184,0.15)" },
};

const PLOTLY_CONFIG = { responsive: true, displayModeBar: false };

// ============================================================================
// Navigation & Notifications
// ============================================================================
function switchSection(sectionId) {
    document.querySelectorAll(".soc-section").forEach((el) => el.classList.remove("active"));
    const target = document.getElementById(sectionId);
    if (target) target.classList.add("active");

    document.querySelectorAll(".soc-nav-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.section === sectionId);
    });

    if (sectionId === "sec-overview") refreshOverview();
    if (sectionId === "sec-live") refreshLivePackets();
    if (sectionId === "sec-detection") loadDatasetsList();
    if (sectionId === "sec-alerts") loadAlerts();
    if (sectionId === "sec-analytics") loadAnalytics();
    if (sectionId === "sec-logs") loadLogs();
}

document.querySelectorAll(".soc-nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.section));
});

function showBanner(message, level = "info") {
    const area = document.getElementById("toastArea");
    const colorMap = {
        success: "alert-success",
        danger: "alert-danger",
        warning: "alert-warning",
        info: "alert-info",
    };
    const cls = colorMap[level] || "alert-info";
    const wrapper = document.createElement("div");
    wrapper.className = `alert ${cls} alert-dismissible fade show py-2 px-3 small shadow-sm mb-2`;
    wrapper.innerHTML = `
        <span>${escapeHtml(message)}</span>
        <button type="button" class="btn-close btn-close-white py-2" data-bs-dismiss="alert"></button>
    `;
    area.prepend(wrapper);
    setTimeout(() => {
        if (wrapper.parentNode) wrapper.remove();
    }, 6500);
}

function escapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function fmtConf(val) {
    if (val === null || val === undefined || isNaN(val)) return '<span class="text-muted">--</span>';
    return `${(Number(val) * 100).toFixed(1)}%`;
}

function sevBadge(sev) {
    const s = escapeHtml(sev || "INFO");
    return `<span class="sev-badge sev-${s}">${s}</span>`;
}

function modeBadge(mode) {
    const m = escapeHtml(mode || "LIVE");
    return `<span class="mode-badge mode-${m}">${m}</span>`;
}

// ============================================================================
// Overview & Real-Time Polling
// ============================================================================
async function refreshOverview() {
    try {
        const res = await fetch("/api/overview");
        const data = await res.json();
        if (!data.ok) return;
        cachedOverview = data;

        const mon = data.monitoring;
        const sum = data.summary;
        const mod = data.active_model;

        // Monitoring Status Pill & Buttons
        const pill = document.getElementById("monitoringStatusPill");
        const statusTxt = document.getElementById("monitoringStatusText");
        pill.className = `status-pill ${mon.is_running ? "active" : "stopped"}`;
        statusTxt.textContent = `MONITORING: ${mon.status_text}`;

        document.getElementById("activeIfaceLabel").textContent = mon.is_running
            ? `Active: ${mon.active_interfaces.join(", ")} (${mon.session_captured_packets} pkts)`
            : `Standby (${data.capabilities.interface_count} interface(s) available)`;

        document.getElementById("btnTopStart").disabled = mon.is_running;
        document.getElementById("btnTopStop").disabled = !mon.is_running;
        document.getElementById("btnLiveStart").disabled = mon.is_running;
        document.getElementById("btnLiveStop").disabled = !mon.is_running;
        document.getElementById("liveSessionCounter").textContent =
            `Session Captured: ${mon.session_captured_packets} packets (${mon.status_text})`;

        // KPI Values
        document.getElementById("kpiTotalPackets").textContent = sum.total_packets.toLocaleString();
        document.getElementById("kpiModeSplit").textContent =
            `Live: ${sum.live_packets.toLocaleString()} | Dataset: ${sum.dataset_records.toLocaleString()}`;
        document.getElementById("kpiNormalTraffic").textContent = sum.normal_traffic.toLocaleString();
        const normPct = sum.total_packets > 0
            ? `${((sum.normal_traffic / sum.total_packets) * 100).toFixed(1)}% of analyzed traffic`
            : "Benign verified flows";
        document.getElementById("kpiNormalPct").textContent = normPct;
        document.getElementById("kpiSuspiciousTraffic").textContent = sum.suspicious_traffic.toLocaleString();
        document.getElementById("kpiDetectedAttacks").textContent = sum.detected_attacks.toLocaleString();
        document.getElementById("kpiAlertsCount").textContent =
            `${sum.total_alerts} security alerts (${sum.critical_high_alerts} High/Critical)`;
        document.getElementById("navAlertBadge").textContent = sum.total_alerts;

        if (mod && mod.loaded && mod.metrics) {
            document.getElementById("kpiModelName").textContent = mod.model_name;
            document.getElementById("kpiModelAcc").textContent =
                `Acc: ${(mod.metrics.accuracy * 100).toFixed(2)}% | F1: ${(mod.metrics.f1_score * 100).toFixed(2)}%`;
            document.getElementById("sidebarModelTag").textContent = `${mod.model_name} (${mod.schema_type})`;
        } else {
            document.getElementById("kpiModelName").textContent = "Not Trained";
            document.getElementById("sidebarModelTag").textContent = "Unloaded";
        }

        // Notify if a brand-new live alert arrived
        if (data.recent_alerts && data.recent_alerts.length > 0) {
            const newest = data.recent_alerts[0];
            if (lastKnownAlertId !== 0 && newest.id > lastKnownAlertId && newest.source_mode === "LIVE") {
                showBanner(
                    `SECURITY ALERT [${newest.severity}]: ${newest.attack_type} from ${newest.src_ip || "unknown"} — ${newest.description}`,
                    newest.severity === "CRITICAL" || newest.severity === "HIGH" ? "danger" : "warning"
                );
            }
            if (newest.id > lastKnownAlertId) {
                lastKnownAlertId = newest.id;
            }
        }

        renderOverviewTables(data.recent_alerts || [], sum.suspicious_ips || []);
        if (document.getElementById("sec-overview").classList.contains("active")) {
            renderOverviewCharts(sum);
        }
        if (document.getElementById("sec-live").classList.contains("active") && mon.is_running) {
            renderLivePacketsTable(data.recent_packets || []);
        }
    } catch (err) {
        console.error("Overview refresh error:", err);
    }
}

function renderOverviewTables(alerts, suspiciousIps) {
    const abody = document.getElementById("overviewAlertsBody");
    if (!alerts.length) {
        abody.innerHTML = '<tr><td colspan="7" class="text-center text-secondary py-4">No security alerts triggered yet.</td></tr>';
    } else {
        abody.innerHTML = alerts.slice(0, 10).map((a) => `
            <tr>
                <td class="mono text-secondary">${escapeHtml(a.timestamp)}</td>
                <td>${modeBadge(a.source_mode)}</td>
                <td class="fw-semibold text-warning">${escapeHtml(a.attack_type)}</td>
                <td class="mono">${escapeHtml(a.src_ip || "-")}</td>
                <td class="mono">${escapeHtml(a.dst_ip || "-")}${a.dst_port ? ":" + a.dst_port : ""}</td>
                <td>${fmtConf(a.confidence)}</td>
                <td>${sevBadge(a.severity)}</td>
            </tr>
        `).join("");
    }

    const sbody = document.getElementById("suspiciousIpsBody");
    if (!suspiciousIps.length) {
        sbody.innerHTML = '<tr><td colspan="4" class="text-center text-secondary py-4">No suspicious hosts flagged.</td></tr>';
    } else {
        sbody.innerHTML = suspiciousIps.map((ip) => `
            <tr>
                <td class="mono fw-semibold text-info">${escapeHtml(ip.src_ip)}</td>
                <td><span class="badge bg-danger bg-opacity-25 text-light">${ip.alert_count}</span></td>
                <td class="small">${escapeHtml(ip.attack_types)}</td>
                <td>${sevBadge(ip.max_severity)}</td>
            </tr>
        `).join("");
    }
}

function renderOverviewCharts(sum) {
    const tl = sum.traffic_timeline || [];
    const xBuckets = tl.length ? tl.map((r) => r.bucket) : ["Now"];
    const yNorm = tl.length ? tl.map((r) => r.normal) : [0];
    const yMal = tl.length ? tl.map((r) => r.malicious) : [0];

    Plotly.react(
        "chartOverviewTimeline",
        [
            {
                x: xBuckets,
                y: yNorm,
                name: "Normal Traffic",
                type: "scatter",
                mode: "lines+markers",
                fill: "tozeroy",
                line: { color: "#10b981", width: 2.5 },
                fillcolor: "rgba(16,185,129,0.12)",
            },
            {
                x: xBuckets,
                y: yMal,
                name: "Malicious / Attack",
                type: "scatter",
                mode: "lines+markers",
                fill: "tozeroy",
                line: { color: "#f43f5e", width: 2.5 },
                fillcolor: "rgba(244,63,94,0.15)",
            },
        ],
        {
            ...PLOTLY_DARK_LAYOUT,
            legend: { orientation: "h", y: 1.13, x: 0 },
        },
        PLOTLY_CONFIG
    );

    const dist = sum.attack_distribution || [];
    if (!dist.length) {
        Plotly.react(
            "chartOverviewAttacks",
            [
                {
                    labels: ["No Attacks Logged"],
                    values: [1],
                    type: "pie",
                    hole: 0.62,
                    marker: { colors: ["#1e293b"] },
                    textinfo: "label",
                },
            ],
            { ...PLOTLY_DARK_LAYOUT, showlegend: false },
            PLOTLY_CONFIG
        );
    } else {
        Plotly.react(
            "chartOverviewAttacks",
            [
                {
                    labels: dist.map((d) => d.label),
                    values: dist.map((d) => d.count),
                    type: "pie",
                    hole: 0.58,
                    marker: {
                        colors: ["#f43f5e", "#f59e0b", "#38bdf8", "#a855f7", "#fb923c", "#10b981"],
                    },
                    textinfo: "label+percent",
                },
            ],
            {
                ...PLOTLY_DARK_LAYOUT,
                margin: { t: 16, r: 16, b: 16, l: 16 },
                legend: { orientation: "h", y: -0.08 },
            },
            PLOTLY_CONFIG
        );
    }
}

// ============================================================================
// Live Network Monitoring Controls
// ============================================================================
async function loadInterfaces() {
    try {
        const res = await fetch("/api/interfaces");
        const data = await res.json();
        if (!data.ok) return;

        const sel = document.getElementById("selectInterface");
        sel.innerHTML = '<option value="AUTO">Auto (Active Interface + Npcap Loopback)</option>';
        (data.interfaces || []).forEach((iface) => {
            const opt = document.createElement("option");
            opt.value = iface.id;
            opt.textContent = `${iface.name}${iface.ip ? " [" + iface.ip + "]" : ""}${iface.is_loopback ? " (Loopback)" : ""}`;
            sel.appendChild(opt);
        });
    } catch (e) {
        console.warn("Could not load interfaces:", e);
    }
}

async function startMonitoring() {
    const iface = document.getElementById("selectInterface")?.value || "AUTO";
    const bpf = document.getElementById("inputBpfFilter")?.value || "ip";
    try {
        const res = await fetch("/api/monitoring/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ interface: iface, bpf_filter: bpf }),
        });
        const data = await res.json();
        if (!data.ok) {
            showBanner(`Could not start monitoring: ${data.error}`, "danger");
            return;
        }
        showBanner(data.message, "success");
        await refreshOverview();
        await refreshLivePackets();
    } catch (err) {
        showBanner(`Network error starting sniffer: ${err}`, "danger");
    }
}

async function stopMonitoring() {
    try {
        const res = await fetch("/api/monitoring/stop", { method: "POST" });
        const data = await res.json();
        if (!data.ok) {
            showBanner(`Error stopping monitoring: ${data.error}`, "danger");
            return;
        }
        showBanner(data.message, "info");
        await refreshOverview();
        await refreshLivePackets();
    } catch (err) {
        showBanner(`Network error stopping sniffer: ${err}`, "danger");
    }
}

async function refreshLivePackets() {
    try {
        const res = await fetch("/api/live/packets?limit=80");
        const data = await res.json();
        if (!data.ok) return;
        renderLivePacketsTable(data.packets || []);
    } catch (err) {
        console.error("Error refreshing live packets:", err);
    }
}

function renderLivePacketsTable(packets) {
    const tbody = document.getElementById("livePacketsBody");
    if (!packets.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="text-center text-secondary py-4">No live packets captured yet. Start monitoring or trigger safe localhost traffic above.</td></tr>';
        return;
    }
    tbody.innerHTML = packets.map((p) => {
        const isMal = p.classification && p.classification !== "Normal";
        const clsBadge = isMal
            ? `<span class="sev-badge sev-${escapeHtml(p.severity || "MEDIUM")}">${escapeHtml(p.classification)}</span>`
            : `<span class="sev-badge sev-Normal">Normal</span>`;
        return `
            <tr>
                <td class="mono text-secondary">${escapeHtml(p.timestamp)}</td>
                <td class="mono">${escapeHtml(p.src_ip || "-")}</td>
                <td class="mono">${p.src_port ?? "-"}</td>
                <td class="mono">${escapeHtml(p.dst_ip || "-")}</td>
                <td class="mono">${p.dst_port ?? "-"}</td>
                <td><span class="badge bg-secondary bg-opacity-25 text-info">${escapeHtml(p.protocol || "IP")}</span></td>
                <td class="mono small">${p.packet_length || 0}B ${p.tcp_flags ? "[" + escapeHtml(p.tcp_flags) + "]" : ""}</td>
                <td>${clsBadge}</td>
                <td>${fmtConf(p.confidence)}</td>
            </tr>
        `;
    }).join("");
}

async function triggerLocalTraffic(mode) {
    try {
        const res = await fetch("/api/demo/local-traffic", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode }),
        });
        const data = await res.json();
        if (!data.ok) {
            showBanner(data.error || "Traffic test failed.", "danger");
            return;
        }
        showBanner(data.message, data.monitoring_active ? "info" : "warning");
        setTimeout(() => {
            refreshLivePackets();
            refreshOverview();
        }, 550);
    } catch (err) {
        showBanner(`Error running localhost simulation: ${err}`, "danger");
    }
}

// ============================================================================
// Dataset Upload, Model Training & Batch Detection
// ============================================================================
async function loadDatasetsList(selectedOverride = null) {
    try {
        const res = await fetch("/api/datasets");
        const data = await res.json();
        if (!data.ok) return;

        const sel = document.getElementById("selectDataset");
        const prev = selectedOverride || sel.value;
        sel.innerHTML = "";
        (data.datasets || []).forEach((ds) => {
            const opt = document.createElement("option");
            opt.value = ds.name;
            opt.textContent = `${ds.name} (${ds.source}, ${ds.size_kb} KB)`;
            sel.appendChild(opt);
        });
        if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
            sel.value = prev;
        }
    } catch (err) {
        console.error("Dataset list error:", err);
    }
}

async function uploadDataset() {
    const fileInput = document.getElementById("datasetFileInput");
    if (!fileInput.files || !fileInput.files.length) {
        showBanner("Please choose a .csv or .txt network dataset file first.", "warning");
        return;
    }

    const btn = document.getElementById("btnUploadDataset");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Inspecting Dataset...';

    const formData = new FormData();
    formData.append("file", fileInput.files[0]);

    try {
        const res = await fetch("/api/datasets/upload", { method: "POST", body: formData });
        const data = await res.json();
        if (!data.ok) {
            showBanner(data.error, "danger");
            return;
        }
        showBanner(data.message, "success");

        const d = data.dataset;
        const box = document.getElementById("uploadSummaryBox");
        box.classList.remove("d-none");
        document.getElementById("uploadSumTitle").textContent =
            `Verified: ${d.file_name} [Schema: ${d.schema_type}]`;

        const lblDist = Object.entries(d.label_distribution || {})
            .map(([k, v]) => `${escapeHtml(k)}: ${v}`)
            .join(", ") || "Unlabeled (Inference Ready)";

        document.getElementById("uploadSumMetrics").innerHTML = `
            <div class="col-6">Rows: <strong class="text-light">${d.rows.toLocaleString()}</strong></div>
            <div class="col-6">Columns: <strong class="text-light">${d.columns}</strong></div>
            <div class="col-6">Missing Cleaned: <strong class="text-warning">${d.missing_values_found}</strong></div>
            <div class="col-6">Inf Cleaned: <strong class="text-warning">${d.infinite_values_cleaned}</strong></div>
            <div class="col-12 mt-1">Classes: <span class="text-info">${lblDist}</span></div>
        `;
        await loadDatasetsList(d.file_name);
    } catch (err) {
        showBanner(`Upload failed: ${err}`, "danger");
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-upload me-1"></i>Upload & Verify Preprocessing';
    }
}

async function trainModel() {
    const datasetName = document.getElementById("selectDataset").value;
    const classifier = document.getElementById("selectClassifier").value;
    const btn = document.getElementById("btnTrainModel");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Training ML Pipeline...';

    try {
        const res = await fetch("/api/model/train", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ dataset_name: datasetName, classifier }),
        });
        const data = await res.json();
        if (!data.ok) {
            showBanner(`Training error: ${data.error}`, "danger");
            return;
        }
        showBanner(data.message, "success");
        const ev = data.evaluation;
        const m = ev.active_metrics;

        document.getElementById("detectionResultSummary").innerHTML = `
            <div class="text-success fw-semibold mb-1">
                <i class="bi bi-check-circle-fill me-1"></i>Model Trained &amp; Activated: ${escapeHtml(ev.active_model)} (${escapeHtml(ev.schema_type)})
            </div>
            <div class="row g-2 text-light">
                <div class="col-6 col-md-3">Accuracy: <strong>${(m.accuracy * 100).toFixed(2)}%</strong></div>
                <div class="col-6 col-md-3">Precision: <strong>${(m.precision * 100).toFixed(2)}%</strong></div>
                <div class="col-6 col-md-3">Recall: <strong>${(m.recall * 100).toFixed(2)}%</strong></div>
                <div class="col-6 col-md-3">F1-Score: <strong>${(m.f1_score * 100).toFixed(2)}%</strong></div>
            </div>
            <div class="small text-secondary mt-1">
                Train/Test Split: ${ev.num_train_rows} / ${ev.num_test_rows} rows (Pre-split scaled &amp; encoded, zero leakage).
                Isolation Forest trained on ${ev.isolation_forest.trained_on_normal_samples} normal flows.
            </div>
        `;
        await refreshOverview();
    } catch (err) {
        showBanner(`Error during model training: ${err}`, "danger");
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-cpu me-1"></i>Train Model (Labeled Dataset)';
    }
}

async function runBatchDetection() {
    const datasetName = document.getElementById("selectDataset").value;
    const classifier = document.getElementById("selectClassifier").value;
    const btn = document.getElementById("btnRunDetection");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Running Inference...';

    try {
        const res = await fetch("/api/detection/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ dataset_name: datasetName, classifier, max_rows: 1000 }),
        });
        const data = await res.json();
        if (!data.ok) {
            showBanner(`Detection error: ${data.error}`, "danger");
            return;
        }
        showBanner(data.message, data.result.malicious_count > 0 ? "warning" : "success");

        const r = data.result;
        const bd = Object.entries(r.attack_breakdown || {})
            .map(([k, v]) => `<span class="badge bg-dark border border-secondary me-1">${escapeHtml(k)}: ${v}</span>`)
            .join(" ");

        let verHtml = "";
        if (r.verification && r.verification.has_ground_truth) {
            verHtml = `
                <div class="mt-2 pt-2 border-top border-secondary border-opacity-25 text-info">
                    <strong>Ground-Truth Verification:</strong>
                    Binary Threat Accuracy: <strong>${(r.verification.binary_threat_accuracy * 100).toFixed(2)}%</strong> |
                    Exact Multi-Class Match: <strong>${(r.verification.exact_multiclass_accuracy * 100).toFixed(2)}%</strong>
                </div>
            `;
        }

        document.getElementById("detectionResultSummary").innerHTML = `
            <div class="fw-semibold text-light mb-1">
                Dataset Analysis Complete: <code>${escapeHtml(r.dataset_name)}</code> via <strong>${escapeHtml(r.model_used)}</strong>
            </div>
            <div class="mb-1">
                Total: <strong class="text-info">${r.total_records}</strong> |
                Normal: <strong class="text-success">${r.normal_count}</strong> |
                Malicious / Anomalous: <strong class="text-danger">${r.malicious_count}</strong>
            </div>
            <div>Class Breakdown: ${bd}</div>
            ${verHtml}
        `;

        document.getElementById("batchVerdictSubtitle").textContent =
            `Showing first ${(r.sample_predictions || []).length} of ${r.total_records} analyzed rows (${r.dataset_name})`;

        const tbody = document.getElementById("batchResultsBody");
        tbody.innerHTML = (r.sample_predictions || []).map((row) => `
            <tr>
                <td class="mono text-secondary">${row.row_index}</td>
                <td>${modeBadge("DATASET")}</td>
                <td class="mono">${escapeHtml(row.src_ip)}</td>
                <td class="mono">${escapeHtml(row.dst_ip)}</td>
                <td class="mono">${row.dst_port ?? "-"} / ${escapeHtml(row.protocol)}</td>
                <td><span class="sev-badge sev-${row.classification === "Normal" ? "Normal" : row.severity}">${escapeHtml(row.classification)}</span></td>
                <td class="small text-secondary">${escapeHtml(row.ground_truth || "Unlabeled")}</td>
                <td>${fmtConf(row.confidence)}</td>
                <td class="mono">${row.anomaly_score !== null ? Number(row.anomaly_score).toFixed(3) : "--"}</td>
                <td>${sevBadge(row.severity)}</td>
            </tr>
        `).join("");

        await refreshOverview();
    } catch (err) {
        showBanner(`Inference error: ${err}`, "danger");
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-search-heart me-1"></i>Run Detection on Dataset';
    }
}

// ============================================================================
// Security Alerts Tab
// ============================================================================
async function loadAlerts() {
    const sev = document.getElementById("alertFilterSeverity").value;
    const mode = document.getElementById("alertFilterMode").value;
    const ip = document.getElementById("alertFilterIp").value;
    const params = new URLSearchParams({ severity: sev, source_mode: mode, ip, limit: "200" });

    try {
        const res = await fetch(`/api/alerts?${params.toString()}`);
        const data = await res.json();
        if (!data.ok) return;

        document.getElementById("alertsTotalCountLabel").textContent = `${data.count} alert(s)`;
        const tbody = document.getElementById("alertsTableBody");
        if (!data.alerts.length) {
            tbody.innerHTML = '<tr><td colspan="10" class="text-center text-secondary py-4">No matching security alerts found.</td></tr>';
            return;
        }
        tbody.innerHTML = data.alerts.map((a) => `
            <tr>
                <td class="mono text-secondary">#${a.id}</td>
                <td class="mono small">${escapeHtml(a.timestamp)}</td>
                <td>${modeBadge(a.source_mode)}</td>
                <td class="fw-semibold text-warning">${escapeHtml(a.attack_type)}</td>
                <td class="mono">${escapeHtml(a.src_ip || "-")}</td>
                <td class="mono">${escapeHtml(a.dst_ip || "-")}${a.dst_port ? ":" + a.dst_port : ""}</td>
                <td><span class="badge bg-dark border border-secondary">${escapeHtml(a.detection_method)}</span></td>
                <td>${fmtConf(a.confidence)}</td>
                <td>${sevBadge(a.severity)}</td>
                <td class="small text-secondary">${escapeHtml(a.description)}</td>
            </tr>
        `).join("");
    } catch (err) {
        console.error("Alerts fetch error:", err);
    }
}

// ============================================================================
// Analytics & Model Evaluation Tab
// ============================================================================
async function loadAnalytics() {
    const schema = document.getElementById("analyticsSchemaSelect").value;
    try {
        const [ovRes, modRes] = await Promise.all([
            fetch("/api/overview"),
            fetch(`/api/model/metrics?schema_type=${encodeURIComponent(schema)}`),
        ]);
        const ovData = await ovRes.json();
        const modData = await modRes.json();

        if (ovData.ok) {
            const sum = ovData.summary;
            // Protocol Distribution Chart
            const protos = sum.protocol_distribution || [];
            Plotly.react(
                "chartProtocolDist",
                [
                    {
                        x: protos.length ? protos.map((p) => p.protocol) : ["TCP", "UDP", "ICMP"],
                        y: protos.length ? protos.map((p) => p.count) : [0, 0, 0],
                        type: "bar",
                        marker: { color: ["#38bdf8", "#6366f1", "#10b981", "#f59e0b", "#a855f7"] },
                    },
                ],
                PLOTLY_DARK_LAYOUT,
                PLOTLY_CONFIG
            );

            // Normal vs Malicious Chart
            Plotly.react(
                "chartNormalVsMalicious",
                [
                    {
                        labels: ["Normal Traffic", "Malicious / Attack Traffic"],
                        values: [sum.normal_traffic || 0, sum.detected_attacks || 0],
                        type: "pie",
                        hole: 0.55,
                        marker: { colors: ["#10b981", "#f43f5e"] },
                        textinfo: "label+percent+value",
                    },
                ],
                PLOTLY_DARK_LAYOUT,
                PLOTLY_CONFIG
            );
        }

        const ev = modData.active_evaluation;
        if (!ev) return;

        const am = ev.active_metrics;
        document.getElementById("evalAcc").textContent = `${(am.accuracy * 100).toFixed(2)}%`;
        document.getElementById("evalPrec").textContent = `${(am.precision * 100).toFixed(2)}%`;
        document.getElementById("evalRec").textContent = `${(am.recall * 100).toFixed(2)}%`;
        document.getElementById("evalF1").textContent = `${(am.f1_score * 100).toFixed(2)}%`;
        document.getElementById("evalModelLabel").textContent = `${ev.active_model} (${ev.dataset_name})`;
        document.getElementById("evalSplitLabel").textContent = `${ev.num_train_rows} Train / ${ev.num_test_rows} Test`;
        document.getElementById("evalRocLabel").textContent =
            am.roc_auc !== null ? `ROC-AUC: ${(am.roc_auc * 100).toFixed(2)}%` : "Multi-class Verified";
        document.getElementById("evalIsoLabel").textContent =
            `IsoForest Normal Fit: ${ev.isolation_forest?.trained_on_normal_samples || 0} rows`;

        // Classifier Comparison Grouped Bar
        const comp = ev.model_comparison || {};
        const modelNames = Object.keys(comp);
        const seriesDefs = [
            { key: "accuracy", label: "Accuracy", color: "#38bdf8" },
            { key: "precision", label: "Precision", color: "#818cf8" },
            { key: "recall", label: "Recall", color: "#34d399" },
            { key: "f1_score", label: "F1-Score", color: "#f472b6" },
        ];
        Plotly.react(
            "chartModelComparison",
            seriesDefs.map((s) => ({
                x: modelNames,
                y: modelNames.map((m) => Number((comp[m][s.key] * 100).toFixed(2))),
                name: s.label,
                type: "bar",
                marker: { color: s.color },
            })),
            {
                ...PLOTLY_DARK_LAYOUT,
                barmode: "group",
                yaxis: { ...PLOTLY_DARK_LAYOUT.yaxis, range: [80, 102], title: "Score (%)" },
                legend: { orientation: "h", y: 1.14 },
            },
            PLOTLY_CONFIG
        );

        // Confusion Matrix Heatmap
        const cm = am.confusion_matrix || [];
        const classes = ev.class_names || [];
        Plotly.react(
            "chartConfusionMatrix",
            [
                {
                    z: cm,
                    x: classes,
                    y: classes,
                    type: "heatmap",
                    colorscale: "Blues",
                    text: cm,
                    texttemplate: "%{text}",
                    hovertemplate: "True: %{y}<br>Predicted: %{x}<br>Count: %{z}<extra></extra>",
                },
            ],
            {
                ...PLOTLY_DARK_LAYOUT,
                xaxis: { ...PLOTLY_DARK_LAYOUT.xaxis, title: "Predicted Class" },
                yaxis: { ...PLOTLY_DARK_LAYOUT.yaxis, title: "Actual Class", autorange: "reversed" },
                margin: { t: 20, r: 20, b: 60, l: 85 },
            },
            PLOTLY_CONFIG
        );

        // Feature Importances Horizontal Bar
        const feats = (ev.feature_importances || []).slice(0, 12).reverse();
        Plotly.react(
            "chartFeatureImportance",
            [
                {
                    x: feats.map((f) => f.importance),
                    y: feats.map((f) => f.feature),
                    type: "bar",
                    orientation: "h",
                    marker: { color: "#22d3ee" },
                },
            ],
            {
                ...PLOTLY_DARK_LAYOUT,
                margin: { t: 18, r: 24, b: 38, l: 175 },
                xaxis: { ...PLOTLY_DARK_LAYOUT.xaxis, title: "Relative Importance" },
            },
            PLOTLY_CONFIG
        );
    } catch (err) {
        console.error("Analytics load error:", err);
    }
}

// ============================================================================
// Searchable Detection Logs & CSV Export
// ============================================================================
function _buildLogQueryParams() {
    const params = new URLSearchParams();
    const search = document.getElementById("logSearch").value.trim();
    const ip = document.getElementById("logIp").value.trim();
    const atk = document.getElementById("logAttackType").value;
    const dFrom = document.getElementById("logDateFrom").value;
    const dTo = document.getElementById("logDateTo").value;

    if (search) params.set("search", search);
    if (ip) params.set("ip", ip);
    if (atk && atk !== "ALL") params.set("attack_type", atk);
    if (dFrom) params.set("date_from", dFrom);
    if (dTo) params.set("date_to", dTo);
    return params;
}

async function loadLogs() {
    const params = _buildLogQueryParams();
    params.set("limit", "250");
    try {
        const res = await fetch(`/api/logs?${params.toString()}`);
        const data = await res.json();
        if (!data.ok) return;

        document.getElementById("logsCountLabel").textContent = `${data.count} matching record(s)`;
        const tbody = document.getElementById("logsTableBody");
        if (!data.logs.length) {
            tbody.innerHTML = '<tr><td colspan="10" class="text-center text-secondary py-4">No detection logs match your filters.</td></tr>';
            return;
        }
        tbody.innerHTML = data.logs.map((l) => `
            <tr>
                <td class="mono text-secondary">#${l.id}</td>
                <td class="mono small">${escapeHtml(l.timestamp)}</td>
                <td>${modeBadge(l.source_mode)}</td>
                <td class="mono">${escapeHtml(l.src_ip || "-")}${l.src_port ? ":" + l.src_port : ""}</td>
                <td class="mono">${escapeHtml(l.dst_ip || "-")}${l.dst_port ? ":" + l.dst_port : ""}</td>
                <td><span class="badge bg-secondary bg-opacity-25 text-info">${escapeHtml(l.protocol || "-")}</span></td>
                <td><span class="sev-badge sev-${l.classification === "Normal" ? "Normal" : l.severity}">${escapeHtml(l.classification)}</span></td>
                <td>${fmtConf(l.confidence)}</td>
                <td>${sevBadge(l.severity)}</td>
                <td class="small text-secondary">${escapeHtml(l.details || "")}</td>
            </tr>
        `).join("");
    } catch (err) {
        console.error("Log fetch error:", err);
    }
}

function exportLogsCsv() {
    const params = _buildLogQueryParams();
    window.location.href = `/api/logs/export?${params.toString()}`;
}

// ============================================================================
// Bootstrap Initializer
// ============================================================================
document.addEventListener("DOMContentLoaded", async () => {
    await loadInterfaces();
    await loadDatasetsList();
    await refreshOverview();
    pollTimer = setInterval(refreshOverview, 3000);
});
