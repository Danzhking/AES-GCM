const config = window.APP_CONFIG ?? { algorithms: [], defaultAlgorithm: "" };
const algorithmSelect = document.getElementById("algorithm-select");
const plaintextInput = document.getElementById("plaintext");
const aadInput = document.getElementById("aad");
const symmetricOutput = document.getElementById("symmetric-output");
const keygenOutput = document.getElementById("keygen-output");
const perfTableBody = document.querySelector("#perf-table tbody");

const state = {
    lastCiphertext: null,
    key: null,
    nonce: null,
    algorithm: config.defaultAlgorithm,
};

function initAlgorithms() {
    config.algorithms.forEach((name) => {
        const option = document.createElement("option");
        option.value = name;
        option.textContent = name;
        if (name === config.defaultAlgorithm) {
            option.selected = true;
        }
        algorithmSelect.append(option);
    });
}

async function callApi(url, options) {
    const response = await fetch(url, {
        headers: { "Content-Type": "application/json" },
        ...options,
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.error ?? "Неизвестная ошибка");
    }
    return data;
}

function renderJson(target, payload) {
    target.textContent = JSON.stringify(payload, null, 2);
}

async function handleEncrypt() {
    const algorithm = algorithmSelect.value;
    const plaintext = plaintextInput.value.trim();
    if (!plaintext) {
        symmetricOutput.textContent = "Введите текст для шифрования";
        return;
    }
    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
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
        renderJson(symmetricOutput, payload);
    } catch (error) {
        symmetricOutput.textContent = error.message;
    }
}

async function handleDecrypt() {
    if (!state.lastCiphertext || !state.key || !state.nonce) {
        symmetricOutput.textContent =
            "Нет сохранённых данных. Сначала выполните шифрование.";
        return;
    }
    try {
        const payload = await callApi("/api/symmetric", {
            method: "POST",
            body: JSON.stringify({
                action: "decrypt",
                algorithm: state.algorithm,
                ciphertext: state.lastCiphertext,
                aad: aadInput.value || null,
                key: state.key,
                nonce: state.nonce,
            }),
        });
        renderJson(symmetricOutput, payload);
    } catch (error) {
        symmetricOutput.textContent = error.message;
    }
}

async function handleKeygen(type) {
    try {
        const payload = await callApi("/api/keygen", {
            method: "POST",
            body: JSON.stringify({ type }),
        });
        renderJson(keygenOutput, payload);
    } catch (error) {
        keygenOutput.textContent = error.message;
    }
}

async function handlePerformance(algorithm) {
    try {
        const payload = await callApi(
            `/api/performance?algorithm=${encodeURIComponent(algorithm)}`,
            { method: "GET" },
        );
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
    } catch (error) {
        perfTableBody.innerHTML = `<tr><td colspan="3">${error.message}</td></tr>`;
    }
}

document.getElementById("encrypt-btn")?.addEventListener("click", handleEncrypt);
document.getElementById("decrypt-btn")?.addEventListener("click", handleDecrypt);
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

initAlgorithms();



