const config = window.APP_CONFIG ?? { algorithms: [], defaultAlgorithm: "" };

// DOM elements
const algorithmSelect = document.getElementById("algorithm-select");
const fileAlgorithmSelect = document.getElementById("file-algorithm-select");
const plaintextInput = document.getElementById("plaintext");
const aadInput = document.getElementById("aad");
const fileAadInput = document.getElementById("file-aad");
const fileInput = document.getElementById("file-input");
const fileInfo = document.getElementById("file-info");
const symmetricOutput = document.getElementById("symmetric-output");
const resultContent = document.getElementById("result-content");
const keygenOutput = document.getElementById("keygen-output");
const keygenDisplay = document.getElementById("keygen-display");
const perfTableBody = document.querySelector("#perf-table tbody");
const perfChartContainer = document.getElementById("perf-chart-container");
const textMode = document.getElementById("text-mode");
const fileMode = document.getElementById("file-mode");

// State
const state = {
    lastCiphertext: null,
    key: null,
    nonce: null,
    algorithm: config.defaultAlgorithm,
    lastResult: null,
    perfChart: null,
};

// Initialize algorithms in both selects
function initAlgorithms() {
    config.algorithms.forEach((name) => {
        [algorithmSelect, fileAlgorithmSelect].forEach((select) => {
            const option = document.createElement("option");
            option.value = name;
            option.textContent = name;
            if (name === config.defaultAlgorithm) {
                option.selected = true;
            }
            select.append(option);
        });
    });
}

// Mode toggle
document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
        const mode = btn.dataset.mode;
        document.querySelectorAll(".mode-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");

        if (mode === "text") {
            textMode.style.display = "block";
            fileMode.style.display = "none";
        } else {
            textMode.style.display = "none";
            fileMode.style.display = "block";
        }
    });
});

// File input handler
fileInput?.addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) {
        const sizeMB = (file.size / (1024 * 1024)).toFixed(2);
        fileInfo.innerHTML = `📎 ${file.name} (${sizeMB} MB)`;
    } else {
        fileInfo.innerHTML = "";
    }
});

// API call helper
async function callApi(url, options) {
    const response = await fetch(url, {
        ...options,
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.error ?? "Неизвестная ошибка");
    }
    return data;
}

// Render JSON
function renderJson(target, payload) {
    target.textContent = JSON.stringify(payload, null, 2);
}

// Render user-friendly result
function renderResult(payload, isFile = false) {
    const container = resultContent;
    container.innerHTML = "";

    if (payload.error) {
        container.innerHTML = `<div class="field"><div class="field-label">Ошибка</div><div class="field-value" style="color: #ff6b6b;">${payload.error}</div></div>`;
        return;
    }

    if (payload.plaintext) {
        const field = document.createElement("div");
        field.className = "field";
        field.innerHTML = `
            <div class="field-label">Расшифрованный текст</div>
            <div class="field-value">${escapeHtml(payload.plaintext)}</div>
        `;
        container.appendChild(field);
    }

    if (payload.ciphertext) {
        const field = document.createElement("div");
        field.className = "field";
        const shortCipher = payload.ciphertext.substring(0, 100) + (payload.ciphertext.length > 100 ? "..." : "");
        field.innerHTML = `
            <div class="field-label">Зашифрованный текст (Base64)</div>
            <div class="field-value long">${shortCipher}</div>
        `;
        container.appendChild(field);
    }

    if (payload.key) {
        const keyField = document.createElement("div");
        keyField.className = "field";
        keyField.innerHTML = `
            <div class="field-label">Ключ</div>
            <div class="field-value">Base64: ${payload.key.base64.substring(0, 50)}...</div>
            <div class="field-value" style="margin-top: 0.5rem;">Hex: ${payload.key.hex.substring(0, 50)}...</div>
        `;
        container.appendChild(keyField);
    }

    if (payload.nonce) {
        const nonceField = document.createElement("div");
        nonceField.className = "field";
        nonceField.innerHTML = `
            <div class="field-label">Nonce</div>
            <div class="field-value">Base64: ${payload.nonce.base64}</div>
            <div class="field-value" style="margin-top: 0.5rem;">Hex: ${payload.nonce.hex}</div>
        `;
        container.appendChild(nonceField);
    }

    if (isFile && payload.fileData) {
        const downloadBtn = document.createElement("button");
        downloadBtn.className = "download-btn primary";
        downloadBtn.textContent = "💾 Скачать расшифрованный файл";
        downloadBtn.onclick = () => {
            const blob = base64ToBlob(payload.fileData);
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "decrypted_file";
            a.click();
            URL.revokeObjectURL(url);
        };
        container.appendChild(downloadBtn);
    }

    if (payload.ciphertext && isFile) {
        const downloadBtn = document.createElement("button");
        downloadBtn.className = "download-btn secondary";
        downloadBtn.textContent = "💾 Скачать зашифрованный файл";
        downloadBtn.style.marginLeft = "0.5rem";
        downloadBtn.onclick = () => {
            const blob = base64ToBlob(payload.ciphertext);
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "encrypted_file.bin";
            a.click();
            URL.revokeObjectURL(url);
        };
        container.appendChild(downloadBtn);
    }
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

function base64ToBlob(base64) {
    const byteCharacters = atob(base64);
    const byteNumbers = new Array(byteCharacters.length);
    for (let i = 0; i < byteCharacters.length; i++) {
        byteNumbers[i] = byteCharacters.charCodeAt(i);
    }
    const byteArray = new Uint8Array(byteNumbers);
    return new Blob([byteArray]);
}

// Text mode handlers
async function handleEncrypt() {
    const algorithm = algorithmSelect.value;
    const plaintext = plaintextInput.value.trim();
    if (!plaintext) {
        resultContent.innerHTML = '<div class="field"><div class="field-value" style="color: #ff6b6b;">Введите текст для шифрования</div></div>';
        return;
    }
    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                action: "encrypt",
                algorithm,
                plaintext,
                aad: aadInput.value || null,
            }),
        });
        state.lastCiphertext = payload.ciphertext;
        state.key = payload.key?.base64 ?? null;
        state.nonce = payload.nonce?.base64 ?? null;
        state.algorithm = algorithm;
        state.lastResult = payload;
        renderResult(payload);
        renderJson(symmetricOutput, payload);
    } catch (error) {
        resultContent.innerHTML = `<div class="field"><div class="field-value" style="color: #ff6b6b;">${error.message}</div></div>`;
        symmetricOutput.textContent = error.message;
    }
}

async function handleDecrypt() {
    if (!state.lastCiphertext || !state.key || !state.nonce) {
        resultContent.innerHTML = '<div class="field"><div class="field-value" style="color: #ff6b6b;">Нет сохранённых данных. Сначала выполните шифрование.</div></div>';
        return;
    }
    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                action: "decrypt",
                algorithm: state.algorithm,
                ciphertext: state.lastCiphertext,
                aad: aadInput.value || null,
                key: state.key,
                nonce: state.nonce,
            }),
        });
        state.lastResult = payload;
        renderResult(payload);
        renderJson(symmetricOutput, payload);
    } catch (error) {
        resultContent.innerHTML = `<div class="field"><div class="field-value" style="color: #ff6b6b;">${error.message}</div></div>`;
        symmetricOutput.textContent = error.message;
    }
}

// File mode handlers
async function handleFileEncrypt() {
    const file = fileInput.files[0];
    if (!file) {
        resultContent.innerHTML = '<div class="field"><div class="field-value" style="color: #ff6b6b;">Выберите файл для шифрования</div></div>';
        return;
    }

    const formData = new FormData();
    formData.append("file", file);
    formData.append("action", "encrypt");
    formData.append("algorithm", fileAlgorithmSelect.value);
    if (fileAadInput.value) {
        formData.append("aad", fileAadInput.value);
    }

    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
            body: formData,
        });
        state.lastCiphertext = payload.ciphertext;
        state.key = payload.key?.base64 ?? null;
        state.nonce = payload.nonce?.base64 ?? null;
        state.algorithm = fileAlgorithmSelect.value;
        state.lastResult = payload;
        renderResult(payload, true);
        renderJson(symmetricOutput, payload);
    } catch (error) {
        resultContent.innerHTML = `<div class="field"><div class="field-value" style="color: #ff6b6b;">${error.message}</div></div>`;
        symmetricOutput.textContent = error.message;
    }
}

async function handleFileDecrypt() {
    const file = fileInput.files[0];
    if (!file) {
        resultContent.innerHTML = '<div class="field"><div class="field-value" style="color: #ff6b6b;">Выберите файл для расшифровки</div></div>';
        return;
    }

    if (!state.key || !state.nonce) {
        resultContent.innerHTML = '<div class="field"><div class="field-value" style="color: #ff6b6b;">Нет сохранённых ключа и nonce. Сначала выполните шифрование.</div></div>';
        return;
    }

    const formData = new FormData();
    formData.append("file", file);
    formData.append("action", "decrypt");
    formData.append("algorithm", state.algorithm);
    formData.append("key", state.key);
    formData.append("nonce", state.nonce);
    if (fileAadInput.value) {
        formData.append("aad", fileAadInput.value);
    }

    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
            body: formData,
        });
        state.lastResult = payload;
        renderResult(payload, true);
        renderJson(symmetricOutput, payload);
    } catch (error) {
        resultContent.innerHTML = `<div class="field"><div class="field-value" style="color: #ff6b6b;">${error.message}</div></div>`;
        symmetricOutput.textContent = error.message;
    }
}

// Keygen handler
async function handleKeygen(type) {
    try {
        const payload = await callApi("/api/keygen", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ type }),
        });

        // Clear previous content
        keygenDisplay.innerHTML = `
        <div class="field">
            <div class="field-label">Тип ключа</div>
            <div class="field-value">${type}</div>
        </div>
        <div class="field">
            <div class="field-label">Публичный ключ</div>
            <div class="key-field">
                <div class="field-value long key-content" id="public-key">${payload.publicKey}</div>
                <button class="copy-btn" id="copy-public-key">📋 Копировать</button>
            </div>
        </div>
        <div class="field">
            <div class="field-label">Приватный ключ</div>
            <div class="key-field">
                <div class="field-value long key-content" id="private-key">${payload.privateKey}</div>
                <button class="copy-btn" id="copy-private-key">📋 Копировать</button>
            </div>
        </div>
    `;


        document.getElementById("copy-public-key").addEventListener("click", async function () {
            await copyToClipboard("public-key", this);
        });
        document.getElementById("copy-private-key").addEventListener("click", async function () {
            await copyToClipboard("private-key", this);
        });

        renderJson(keygenOutput, payload);
    } catch (error) {
        keygenDisplay.innerHTML = `<div class="field"><div class="field-value" style="color: #ff6b6b;">${error.message}</div></div>`;
        keygenOutput.textContent = error.message;
    }
}

async function copyToClipboard(elementId, button) {
    const element = document.getElementById(elementId);
    const text = element.textContent;

    try {
        await navigator.clipboard.writeText(text);
        const originalText = button.textContent;
        button.textContent = "✅ Скопировано!";
        button.style.background = "#7ed321";
        setTimeout(() => {
            button.textContent = originalText;
            button.style.background = "";
        }, 2000);
    } catch (err) {

        const textArea = document.createElement("textarea");
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        try {
            document.execCommand('copy');
            const originalText = button.textContent;
            button.textContent = "✅ Скопировано!";
            button.style.background = "#7ed321";
            setTimeout(() => {
                button.textContent = originalText;
                button.style.background = "";
            }, 2000);
        } catch (fallbackErr) {
            button.textContent = "❌ Ошибка копирования";
            button.style.background = "#ff6b6b";
            setTimeout(() => {
                button.textContent = "📋 Копировать";
                button.style.background = "";
            }, 2000);
        }
        document.body.removeChild(textArea);
    }
}


window.copyToClipboard = copyToClipboard;


let perfChart = null;

async function handlePerformance(algorithm) {
    try {
        const payload = await callApi(
            `/api/performance?algorithm=${encodeURIComponent(algorithm)}`,
            { method: "GET" },
        );
        renderPerformanceTable(payload);
        renderPerformanceChart(payload, algorithm);
    } catch (error) {
        perfTableBody.innerHTML = `<tr><td colspan="3" style="color: #ff6b6b;">${error.message}</td></tr>`;
    }
}

async function handlePerformanceBoth() {
    try {
        const [aesData, chachaData] = await Promise.all([
            callApi("/api/performance?algorithm=AES-GCM", { method: "GET" }),
            callApi("/api/performance?algorithm=ChaCha20-Poly1305", { method: "GET" }),
        ]);
        renderPerformanceTable(aesData);
        renderPerformanceChartBoth(aesData, chachaData);
    } catch (error) {
        perfTableBody.innerHTML = `<tr><td colspan="3" style="color: #ff6b6b;">${error.message}</td></tr>`;
    }
}

function renderPerformanceTable(payload) {
    perfTableBody.innerHTML = "";
    payload.measurements.forEach((row) => {
        const tr = document.createElement("tr");
        ["messageSize", "avgMicros", "throughputMBs"].forEach((key) => {
            const td = document.createElement("td");
            td.textContent = row[key];
            tr.append(td);
        });
        perfTableBody.append(tr);
    });
}

function renderPerformanceChart(payload, algorithm) {
    perfChartContainer.style.display = "block";
    const ctx = document.getElementById("perf-chart").getContext("2d");

    if (perfChart) {
        perfChart.destroy();
    }

    const sizes = payload.measurements.map((m) => m.messageSize);
    const throughputs = payload.measurements.map((m) => m.throughputMBs);

    perfChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: sizes.map((s) => `${s} байт`),
            datasets: [{
                label: `Пропускная способность (${algorithm})`,
                data: throughputs,
                borderColor: "#66fcf1",
                backgroundColor: "rgba(102, 252, 241, 0.1)",
                tension: 0.4,
                fill: true,
            }],
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    labels: { color: "#e4e7eb" },
                },
            },
            scales: {
                x: {
                    ticks: { color: "#e4e7eb" },
                    grid: { color: "rgba(255, 255, 255, 0.1)" },
                },
                y: {
                    ticks: { color: "#e4e7eb" },
                    grid: { color: "rgba(255, 255, 255, 0.1)" },
                    title: {
                        display: true,
                        text: "MB/s",
                        color: "#e4e7eb",
                    },
                },
            },
        },
    });
}

function renderPerformanceChartBoth(aesData, chachaData) {
    perfChartContainer.style.display = "block";
    const ctx = document.getElementById("perf-chart").getContext("2d");

    if (perfChart) {
        perfChart.destroy();
    }

    const sizes = aesData.measurements.map((m) => m.messageSize);
    const aesThroughputs = aesData.measurements.map((m) => m.throughputMBs);
    const chachaThroughputs = chachaData.measurements.map((m) => m.throughputMBs);

    perfChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: sizes.map((s) => `${s} байт`),
            datasets: [
                {
                    label: "AES-GCM",
                    data: aesThroughputs,
                    borderColor: "#4a90e2",
                    backgroundColor: "rgba(74, 144, 226, 0.1)",
                    tension: 0.4,
                    fill: true,
                },
                {
                    label: "ChaCha20-Poly1305",
                    data: chachaThroughputs,
                    borderColor: "#7ed321",
                    backgroundColor: "rgba(126, 211, 33, 0.1)",
                    tension: 0.4,
                    fill: true,
                },
            ],
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    labels: { color: "#e4e7eb" },
                },
            },
            scales: {
                x: {
                    ticks: { color: "#e4e7eb" },
                    grid: { color: "rgba(255, 255, 255, 0.1)" },
                },
                y: {
                    ticks: { color: "#e4e7eb" },
                    grid: { color: "rgba(255, 255, 255, 0.1)" },
                    title: {
                        display: true,
                        text: "MB/s",
                        color: "#e4e7eb",
                    },
                },
            },
        },
    });
}

// Toggle JSON views
document.getElementById("toggle-json")?.addEventListener("click", () => {
    const output = symmetricOutput;
    const btn = document.getElementById("toggle-json");
    if (output.style.display === "none") {
        output.style.display = "block";
        btn.textContent = "👁️ Скрыть JSON";
    } else {
        output.style.display = "none";
        btn.textContent = "📄 Показать JSON";
    }
});

document.getElementById("toggle-keygen-json")?.addEventListener("click", () => {
    const output = keygenOutput;
    const btn = document.getElementById("toggle-keygen-json");
    if (output.style.display === "none") {
        output.style.display = "block";
        btn.textContent = "👁️ Скрыть JSON";
    } else {
        output.style.display = "none";
        btn.textContent = "📄 Показать JSON";
    }
});

// Event listeners
document.getElementById("encrypt-btn")?.addEventListener("click", handleEncrypt);
document.getElementById("decrypt-btn")?.addEventListener("click", handleDecrypt);
document.getElementById("file-encrypt-btn")?.addEventListener("click", handleFileEncrypt);
document.getElementById("file-decrypt-btn")?.addEventListener("click", handleFileDecrypt);
document
    .querySelector("[data-key-type='RSA']")
    ?.addEventListener("click", () => handleKeygen("RSA"));
document
    .querySelector("[data-key-type='ECC']")
    ?.addEventListener("click", () => handleKeygen("ECC"));
document
    .getElementById("perf-aes")
    ?.addEventListener("click", () => handlePerformance("AES-GCM"));
document
    .getElementById("perf-chacha")
    ?.addEventListener("click", () => handlePerformance("ChaCha20-Poly1305"));
document
    .getElementById("perf-both")
    ?.addEventListener("click", handlePerformanceBoth);

initAlgorithms();
