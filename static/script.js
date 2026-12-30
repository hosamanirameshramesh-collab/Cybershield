// ======================================
// CYBERSHIELD - SHARED HELPERS
// ======================================

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, function (char) {
        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;",
        }[char];
    });
}

async function postJSON(url, payload) {
    const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.error || "Request failed. Please try again.");
    }
    return data;
}

function showInlineError(elementId, message) {
    const el = document.getElementById(elementId);
    if (!el) return;
    el.textContent = message;
    el.style.display = "block";
}

function clearInlineError(elementId) {
    const el = document.getElementById(elementId);
    if (!el) return;
    el.textContent = "";
    el.style.display = "none";
}

async function copyTextWithFallback(text) {
    if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return;
    }
    const helper = document.createElement("textarea");
    helper.value = text;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.opacity = "0";
    document.body.appendChild(helper);
    helper.focus();
    helper.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(helper);
    if (!ok) {
        throw new Error("Copy failed");
    }
}

// ======================================
// MOBILE NAVIGATION DRAWER
// ======================================

const menuToggle = document.getElementById("menuToggle");
const mainNav = document.getElementById("mainNav");

if (menuToggle && mainNav) {
    function closeMobileMenu() {
        mainNav.classList.remove("open");
        menuToggle.setAttribute("aria-expanded", "false");
        menuToggle.textContent = "☰";
    }

    menuToggle.addEventListener("click", (event) => {
        event.stopPropagation();
        const isOpen = mainNav.classList.toggle("open");
        menuToggle.setAttribute("aria-expanded", String(isOpen));
        menuToggle.textContent = isOpen ? "✕" : "☰";
    });

    mainNav.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", closeMobileMenu);
    });

    document.addEventListener("click", (event) => {
        if (
            mainNav.classList.contains("open") &&
            !mainNav.contains(event.target) &&
            !menuToggle.contains(event.target)
        ) {
            closeMobileMenu();
        }
    });

    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && mainNav.classList.contains("open")) {
            closeMobileMenu();
        }
    });

    window.addEventListener("resize", () => {
        if (window.innerWidth > 768 && mainNav.classList.contains("open")) {
            closeMobileMenu();
        }
    });
}

// ======================================
// 1. ADVANCED PHISHING URL SCANNER
// ======================================

const urlForm = document.getElementById("urlForm");
let latestReport = null;

if (urlForm) {
    const urlInput = document.getElementById("urlInput");
    const scanButton = document.getElementById("scanButton");
    const resultBox = document.getElementById("urlResult");

    document.querySelectorAll(".chip-btn[data-url]").forEach((chip) => {
        chip.addEventListener("click", () => {
            urlInput.value = chip.dataset.url;
            urlForm.dispatchEvent(new Event("submit", { cancelable: true }));
        });
    });

    urlForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        const rawUrl = urlInput.value.trim();

        scanButton.disabled = true;
        scanButton.textContent = "⏳ Analyzing URL...";
        clearInlineError("urlError");
        resultBox.style.display = "none";

        try {
            const data = await postJSON("/api/analyze-url", { url: rawUrl });

            const warningList = document.getElementById("warningList");
            if (data.warnings.length > 0) {
                warningList.innerHTML = data.warnings
                    .map(
                        (w) => `
                        <li class="warning-item">
                            <strong>⚠ ${escapeHTML(w.title)}</strong>
                            <p>${escapeHTML(w.detail)}</p>
                        </li>
                    `
                    )
                    .join("");
            } else {
                warningList.innerHTML =
                    "<li>No listed warning patterns were detected.</li>";
            }

            const passedList = document.getElementById("passedList");
            passedList.innerHTML = data.passed
                .map((item) => `<li>✓ ${escapeHTML(item)}</li>`)
                .join("");

            document.getElementById("recommendationList").innerHTML =
                data.recommendations
                    .map((item) => `<li>• ${escapeHTML(item)}</li>`)
                    .join("");

            document.getElementById("riskScore").textContent = data.score;
            document.getElementById("riskTitle").textContent = data.level;
            document.getElementById("riskDescription").textContent =
                data.description;

            const badge = document.getElementById("riskBadge");
            badge.textContent = data.level;
            badge.style.background = data.color;

            const scoreCircle = document.getElementById("scoreCircle");
            scoreCircle.style.setProperty("--score-color", data.color);
            scoreCircle.style.setProperty(
                "--score-angle",
                `${data.score * 3.6}deg`
            );

            document.getElementById("domainInfo").textContent =
                data.url_info.domain;
            document.getElementById("protocolInfo").textContent =
                data.url_info.protocol;
            document.getElementById("httpsInfo").textContent =
                data.url_info.https ? "Yes" : "No";
            document.getElementById("subdomainInfo").textContent = String(
                data.url_info.subdomain_count
            );

            latestReport = {
                url: data.url,
                domain: data.url_info.domain,
                score: data.score,
                level: data.level,
                warnings: data.warnings,
                date: data.timestamp,
            };

            resultBox.style.display = "block";
            resultBox.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (err) {
            showInlineError("urlError", err.message);
        } finally {
            scanButton.disabled = false;
            scanButton.textContent = "🔍 Analyze Website";
        }
    });
}

const downloadButton = document.getElementById("downloadReport");
if (downloadButton) {
    downloadButton.addEventListener("click", function () {
        if (!latestReport) {
            showInlineError("urlError", "Please analyze a URL first.");
            return;
        }

        const report = [
            "CYBERSHIELD - PHISHING ANALYSIS REPORT",
            "",
            `Date: ${latestReport.date}`,
            `URL: ${latestReport.url}`,
            `Domain: ${latestReport.domain}`,
            `Risk Score: ${latestReport.score}/100`,
            `Risk Level: ${latestReport.level}`,
            "",
            "WARNING SIGNS:",
            latestReport.warnings.length
                ? latestReport.warnings
                      .map((w) => `- ${w.title}: ${w.detail}`)
                      .join("\n")
                : "No listed warning patterns detected.",
            "",
            "IMPORTANT:",
            "This is an educational rule-based screening result.",
            "It is not proof that a website is safe or malicious.",
        ].join("\n");

        const file = new Blob([report], { type: "text/plain" });
        const objectUrl = URL.createObjectURL(file);
        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = "CyberShield_Analysis_Report.txt";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    });
}

// ======================================
// 2. SCAM & FRAUD MESSAGE DETECTOR
// ======================================

const scamForm = document.getElementById("scamForm");
if (scamForm) {
    const scamInput = document.getElementById("scamInput");
    const scamButton = document.getElementById("scamButton");
    const scamResult = document.getElementById("scamResult");

    document.querySelectorAll(".scam-sample").forEach((btn) => {
        btn.addEventListener("click", () => {
            scamInput.value = btn.dataset.message;
            scamForm.dispatchEvent(new Event("submit", { cancelable: true }));
        });
    });

    scamForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        clearInlineError("scamError");
        scamButton.disabled = true;
        scamButton.textContent = "⏳ Screening Message...";

        try {
            const data = await postJSON("/api/analyze-message", {
                message: scamInput.value,
            });

            document.getElementById("scamVerdict").textContent = data.verdict;
            const scamBadge = document.getElementById("scamBadge");
            scamBadge.textContent = `${data.score} / 100`;
            scamBadge.style.background = data.color;

            document.getElementById("scamSummary").textContent = data.summary;

            document.getElementById("scamCategories").innerHTML = data.categories
                .map((cat) => `<span class="tactic-pill">${escapeHTML(cat)}</span>`)
                .join("");

            const findingsEl = document.getElementById("scamFindings");
            findingsEl.innerHTML = data.findings.length
                ? data.findings
                      .map(
                          (f) => `
                          <li class="warning-item">
                              <strong>🚩 ${escapeHTML(f.title)}</strong>
                              <p>${escapeHTML(f.detail)}</p>
                          </li>
                      `
                      )
                      .join("")
                : "<li>No common fraud patterns matched this text.</li>";

            document.getElementById("scamNextSteps").innerHTML = data.next_steps
                .map((step) => `<li>• ${escapeHTML(step)}</li>`)
                .join("");

            scamResult.style.display = "block";
            scamResult.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (err) {
            showInlineError("scamError", err.message);
        } finally {
            scamButton.disabled = false;
            scamButton.textContent = "🛡 Analyze Message";
        }
    });
}

// ======================================
// 3. PASSWORD STRENGTH LAB
// ======================================

const passwordForm = document.getElementById("passwordForm");
if (passwordForm) {
    const passwordInput = document.getElementById("passwordInput");
    const toggleBtn = document.getElementById("togglePassword");
    const generateBtn = document.getElementById("generatePassphrase");
    const copyBtn = document.getElementById("copyPassphrase");
    const generatedBox = document.getElementById("generatedBox");
    const generatedCode = document.getElementById("generatedPassphrase");
    const passwordResult = document.getElementById("passwordResult");

    toggleBtn.addEventListener("click", () => {
        const isHidden = passwordInput.type === "password";
        passwordInput.type = isHidden ? "text" : "password";
        toggleBtn.textContent = isHidden ? "Hide" : "Show";
    });

    async function runPasswordCheck(pw) {
        const data = await postJSON("/api/check-password", { password: pw });
        document.getElementById("passwordStrengthLabel").textContent =
            data.strength;

        const badge = document.getElementById("passwordScoreBadge");
        badge.textContent = `${data.score} / 100`;
        badge.style.background = data.color;

        const meterFill = document.getElementById("passwordMeterFill");
        meterFill.style.width = `${data.score}%`;
        meterFill.style.backgroundColor = data.color;

        document.getElementById(
            "entropyInfo"
        ).textContent = `${data.entropy_bits} bits`;
        document.getElementById("crackTierInfo").textContent = data.crack_tier;

        const checkLabels = [
            ["length_12_plus", "12+ characters"],
            ["lowercase", "Lowercase letters"],
            ["uppercase", "Uppercase letters"],
            ["digits", "Numbers"],
            ["symbols", "Special symbols"],
        ];

        document.getElementById("passwordChecks").innerHTML = checkLabels
            .map(([key, label]) => {
                const ok = data.checks[key];
                return `<li>${ok ? "✅" : "⬜"} ${escapeHTML(label)}</li>`;
            })
            .join("");

        document.getElementById("passwordIssues").innerHTML = data.issues.length
            ? data.issues
                  .map(
                      (issue) =>
                          `<li class="warning-item">${escapeHTML(issue)}</li>`
                  )
                  .join("")
            : "<li>✓ No common structural weaknesses detected.</li>";

        passwordResult.style.display = "block";
    }

    passwordForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        clearInlineError("passwordError");
        try {
            await runPasswordCheck(passwordInput.value);
        } catch (err) {
            showInlineError("passwordError", err.message);
        }
    });

    generateBtn.addEventListener("click", async () => {
        clearInlineError("passwordError");
        try {
            const res = await fetch("/api/generate-passphrase");
            const data = await res.json();
            generatedCode.textContent = data.passphrase;
            generatedBox.style.display = "flex";
            passwordInput.value = data.passphrase;
            passwordInput.type = "text";
            toggleBtn.textContent = "Hide";
            await runPasswordCheck(data.passphrase);
        } catch {
            showInlineError("passwordError", "Could not generate passphrase. Please try again.");
        }
    });

    copyBtn.addEventListener("click", async () => {
        if (!generatedCode.textContent) return;
        try {
            await copyTextWithFallback(generatedCode.textContent);
            copyBtn.textContent = "Copied!";
            setTimeout(() => {
                copyBtn.textContent = "Copy";
            }, 1500);
        } catch {
            showInlineError("passwordError", "Copy failed—please select and copy the passphrase manually.");
        }
    });
}

// ======================================
// 4. CYBER AWARENESS QUIZ
// ======================================

const quizForm = document.getElementById("quizForm");
if (quizForm) {
    quizForm.addEventListener("submit", async function (event) {
        event.preventDefault();

        const answers = {};
        ["q1", "q2", "q3", "q4", "q5"].forEach((name) => {
            const selected = quizForm.querySelector(
                `input[name="${name}"]:checked`
            );
            if (selected) {
                answers[name] = selected.value;
            }
        });

        const result = document.getElementById("quizResult");
        result.style.display = "block";

        try {
            const data = await postJSON("/api/quiz-submit", { answers });

            const message =
                data.score === data.total
                    ? "Excellent! You have strong cyber awareness."
                    : data.score >= 3
                    ? "Good work! Review the explanations below to sharpen your defenses."
                    : "Keep practising—review the explanations below and try again.";

            const feedbackHTML = data.feedback
                .map(
                    (item) => `
                    <div class="quiz-feedback-item ${
                        item.correct ? "correct" : "incorrect"
                    }">
                        <strong>${item.correct ? "✅" : "❌"} ${escapeHTML(
                        item.question
                    )}</strong>
                        <p>${escapeHTML(item.explanation)}</p>
                    </div>
                `
                )
                .join("");

            result.innerHTML = `
                <h2>Quiz Completed!</h2>
                <h3>Your Score: ${data.score}/${data.total}</h3>
                <p>${escapeHTML(message)}</p>
                <div class="quiz-feedback-list">${feedbackHTML}</div>
                <button class="btn" type="button" onclick="location.reload()">
                    Try Again
                </button>
            `;
        } catch (err) {
            result.innerHTML = `
                <h3>Incomplete Quiz</h3>
                <p>${escapeHTML(err.message)}</p>
            `;
        }
    });
}
