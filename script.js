let currentType = "url";

const tabs = document.querySelectorAll(".tab");
const input = document.getElementById("user-input");
const label = document.getElementById("input-label");
const result = document.getElementById("result");
const loading = document.getElementById("loading");
const analyzeButton = document.getElementById("analyze-btn");

tabs.forEach(tab => {
    tab.addEventListener("click", () => {
        tabs.forEach(item => item.classList.remove("active"));

        tab.classList.add("active");
        currentType = tab.dataset.type;

        if (currentType === "url") {
            label.textContent = "Enter suspicious website URL";
            input.placeholder = "Example: https://example.com";
        } else {
            label.textContent = "Paste suspicious SMS or message";
            input.placeholder = "Paste your suspicious message here...";
        }

        result.hidden = true;
    });
});

analyzeButton.addEventListener("click", async () => {
    const content = input.value.trim();

    if (!content) {
        alert("Please enter a URL or message first.");
        return;
    }

    result.hidden = true;
    loading.hidden = false;
    analyzeButton.disabled = true;

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                type: currentType,
                content: content
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed.");
        }

        document.getElementById("result-status").textContent =
            data.status;

        document.getElementById("result-score").textContent =
            "Risk score: " + data.score + "/100";

        const reasons = document.getElementById("reasons");
        reasons.innerHTML = "";

        data.reasons.forEach(reason => {
            const li = document.createElement("li");
            li.textContent = reason;
            reasons.appendChild(li);
        });

        document.getElementById("recommendation").textContent =
            data.recommendation;

        result.hidden = false;

    } catch (error) {
        alert(error.message);
    } finally {
        loading.hidden = true;
        analyzeButton.disabled = false;
    }
});