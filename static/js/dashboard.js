let riskChart = null;
let trendChart = null;
document.addEventListener("DOMContentLoaded", loadDashboard);
async function loadDashboard() {
    try {
        const [dashboardResponse, analyticsResponse] = await Promise.all([
            fetch("/api/dashboard"), fetch("/api/analytics")
        ]);
        const data = await dashboardResponse.json();
        const analytics = await analyticsResponse.json();
        if (!dashboardResponse.ok || !analyticsResponse.ok) throw new Error("Dashboard data could not be loaded.");
        document.getElementById("totalScans").textContent = data.total_scans ?? 0;
        document.getElementById("totalFindings").textContent = data.total_findings ?? 0;
        document.getElementById("criticalCount").textContent = data.risk_counts?.CRITICAL ?? 0;
        document.getElementById("highCount").textContent = data.risk_counts?.HIGH ?? 0;
        renderRiskChart(data.risk_counts || {});
        renderTrendChart(analytics.scan_trend || []);
        renderRecentScans(data.recent_scans || []);
    } catch (error) {
        console.error("Dashboard error:", error);
    }
}
function renderRiskChart(risks) {
    const canvas = document.getElementById("riskChart");
    if (riskChart) riskChart.destroy();
    riskChart = new Chart(canvas, {
        type: "doughnut",
        data: { labels: ["Critical", "High", "Medium", "Low", "Unassessed"],
            datasets: [{ data: [risks.CRITICAL || 0, risks.HIGH || 0, risks.MEDIUM || 0, risks.LOW || 0, risks.UNASSESSED || 0],
                backgroundColor: ["#dc5366", "#e89b42", "#7188d6", "#3ca981", "#a8b2c1"], borderWidth: 2, borderColor: "#fff" }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { usePointStyle: true, padding: 18 } } } }
    });
}
function renderTrendChart(trend) {
    const canvas = document.getElementById("trendChart");
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(canvas, {
        type: "line",
        data: { labels: trend.map(x => x.date), datasets: [{ label: "Scans", data: trend.map(x => x.scans),
            borderColor: "#2878c8", backgroundColor: "rgba(40,120,200,.12)", fill: true, tension: .3 }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
    });
}
function renderRecentScans(scans) {
    const body = document.getElementById("recentScansBody");
    body.innerHTML = scans.length ? scans.map(s => `<tr>
        <td><strong>#${s.id}</strong></td><td>${escapeDashboard(s.target_name)}</td>
        <td><span class="status-tag ${(s.status || "").toLowerCase()}">${escapeDashboard(s.status)}</span></td>
        <td>${s.total_findings ?? 0}</td><td><a class="table-action" href="/findings?scan_id=${s.id}">Open findings <i class="bi bi-arrow-right"></i></a></td>
    </tr>`).join("") : '<tr><td colspan="5" class="text-center">No scans yet. Start your first assessment.</td></tr>';
}
function escapeDashboard(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
}
