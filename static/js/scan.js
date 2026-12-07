function switchScan(type, button) {
    document.getElementById("imageScanForm").style.display = type === "image" ? "block" : "none";
    document.getElementById("dockerfileScanForm").style.display = type === "dockerfile" ? "block" : "none";
    document.querySelectorAll(".scan-tab").forEach(tab => tab.classList.remove("active"));
    button?.classList.add("active");
    clearScanMessage();
}
function showScanMessage(message, type = "info") {
    const box = document.getElementById("scanMessage");
    box.className = `scan-message ${type}`;
    box.textContent = message;
    box.style.display = "block";
}
function clearScanMessage() {
    const box = document.getElementById("scanMessage");
    if (box) { box.textContent = ""; box.style.display = "none"; }
}
async function readApiResponse(response) {
    const text = await response.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; }
    catch { throw new Error(`Server returned an invalid response (HTTP ${response.status}).`); }
    if (!response.ok) throw new Error(data.error || data.message || `Request failed (HTTP ${response.status}).`);
    return data;
}
function getDeploymentContext() {
    // Default demonstration context. Replace with verified deployment details before research evaluation.
    return {
        environment: "DEVELOPMENT",
        network: "INTERNAL",
        criticality: "MEDIUM",
        data_sensitivity: "INTERNAL",
        exploitability: "UNKNOWN"
    };
}
async function assessScanRisk(scanId) {
    const response = await fetch(`/api/scan/${scanId}/assess-risk`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(getDeploymentContext())
    });
    return readApiResponse(response);
}
async function runScan(endpoint, options, button, label, clearInput) {
    if (button) { button.disabled = true; button.textContent = "Scanning…"; }
    showScanMessage("Security scan is running. This may take a few minutes…", "info");
    try {
        const data = await readApiResponse(await fetch(endpoint, options));
        const scanId = data.scan_id ?? data.id;
        if (!scanId) throw new Error("The scanner did not return a scan ID.");
        showScanMessage("Scan completed. Calculating contextual risk and generating remediation…", "info");
        const assessment = await assessScanRisk(scanId);
        showScanMessage(`${label} completed. ${data.total_findings ?? data.total_vulnerabilities ?? 0} findings detected; ${assessment.total_assessed ?? 0} risk assessments generated. Scan ID: ${scanId}.`, "success");
        if (clearInput) clearInput();
        return scanId;
    } catch (error) {
        console.error(`${label} error:`, error);
        showScanMessage(`${label} failed: ${error.message}`, "error");
        return null;
    } finally {
        if (button) {
            button.disabled = false;
            button.innerHTML = label === "Image scan" ? '<i class="bi bi-shield-check"></i> Start Image Scan' : '<i class="bi bi-search"></i> Start Dockerfile Scan';
        }
    }
}
function scanImage() {
    const input = document.getElementById("imageName");
    const image = input.value.trim();
    if (!image) { showScanMessage("Enter a Docker image name.", "error"); return; }
    const button = document.querySelector('#imageScanForm button[onclick="scanImage()"]');
    return runScan("/api/scan/image", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ image })
    }, button, "Image scan", () => { input.value = ""; });
}
function scanDockerfile() {
    const input = document.getElementById("dockerfile");
    const file = input.files?.[0];
    if (!file) { showScanMessage("Choose a Dockerfile to upload.", "error"); return; }
    const formData = new FormData();
    formData.append("file", file);
    const button = document.querySelector('#dockerfileScanForm button[onclick="scanDockerfile()"]');
    return runScan("/api/scan/dockerfile", { method: "POST", body: formData },
        button, "Dockerfile scan", () => { input.value = ""; });
}
