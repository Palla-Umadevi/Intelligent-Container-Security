let allHistoryRecords = [];
document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("historyFilter")?.addEventListener("change", filterHistory);
    document.getElementById("compareButton")?.addEventListener("click", compareScans);
    loadHistory();
});
async function loadHistory() {
    const tbody = document.getElementById("historyTableBody");
    try {
        const response = await fetch("/api/history");
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Unable to retrieve scan history.");
        allHistoryRecords = data.scans || [];
        populateCompareOptions();
        renderHistory(allHistoryRecords);
    } catch (error) {
        tbody.innerHTML = `<tr><td colspan="7">${escapeHistoryHtml(error.message)}</td></tr>`;
    }
}
function populateCompareOptions() {
    ["compareScanA", "compareScanB"].forEach(id => {
        const select = document.getElementById(id);
        select.innerHTML = '<option value="">Choose scan</option>' + allHistoryRecords
            .map(s => `<option value="${s.id}">#${s.id} · ${escapeHistoryHtml(s.target_name)}</option>`).join("");
    });
}
function filterHistory() {
    const selected = document.getElementById("historyFilter").value.toLowerCase();
    renderHistory(selected === "all" ? allHistoryRecords : allHistoryRecords.filter(s => (s.scan_type || "").toLowerCase() === selected));
}
function renderHistory(scans) {
    const tbody = document.getElementById("historyTableBody");
    if (!scans.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center">No scan records found.</td></tr>';
        return;
    }
    tbody.innerHTML = scans.map(s => {
        const status = (s.status || "unknown").toLowerCase();
        const date = s.started_at ? new Date(s.started_at).toLocaleString() : "—";
        return `<tr>
            <td><strong>#${s.id}</strong></td><td>${escapeHistoryHtml(s.target_name)}</td>
            <td>${escapeHistoryHtml(s.scan_type)}</td><td class="date-cell">${escapeHistoryHtml(date)}</td>
            <td><span class="count-pill">${s.total_findings ?? 0}</span></td>
            <td><span class="status-tag ${status}">${escapeHistoryHtml(s.status || "Unknown")}</span></td>
            <td><a class="table-action" href="/findings?scan_id=${s.id}">View findings <i class="bi bi-arrow-right"></i></a></td>
        </tr>`;
    }).join("");
}
async function compareScans() {
    const a = document.getElementById("compareScanA").value;
    const b = document.getElementById("compareScanB").value;
    const box = document.getElementById("compareResult");
    if (!a || !b || a === b) {
        box.style.display = "block";
        box.innerHTML = '<p class="compare-error">Select two different scans to compare.</p>';
        return;
    }
    box.style.display = "block";
    box.innerHTML = '<p>Comparing scan results…</p>';
    try {
        const response = await fetch(`/api/scans/compare?scan_a=${a}&scan_b=${b}`);
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Comparison failed.");
        box.innerHTML = `
            <div class="compare-summary">
                <div><span>New findings</span><strong class="text-danger">${data.new_findings.length}</strong></div>
                <div><span>Fixed findings</span><strong class="text-success">${data.fixed_findings.length}</strong></div>
                <div><span>Recurring</span><strong>${data.recurring_findings.length}</strong></div>
            </div>
            <p class="compare-caption">Scan #${data.scan_a.id} (${escapeHistoryHtml(data.scan_a.target)}) compared with Scan #${data.scan_b.id} (${escapeHistoryHtml(data.scan_b.target)}). Matches use vulnerability ID/title and package name.</p>
            <div class="compare-columns">
                ${comparisonList("New findings", data.new_findings)}
                ${comparisonList("Fixed findings", data.fixed_findings)}
                ${comparisonList("Recurring findings", data.recurring_findings)}
            </div>`;
    } catch (error) {
        box.innerHTML = `<p class="compare-error">${escapeHistoryHtml(error.message)}</p>`;
    }
}
function comparisonList(title, items) {
    return `<div><h3>${title} (${items.length})</h3>${items.length ? `<ul>${items.slice(0, 8).map(f => `<li>${escapeHistoryHtml(f.title)}</li>`).join("")}</ul>` : '<p>None identified.</p>'}</div>`;
}
function escapeHistoryHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
}
