(function () {
  "use strict";

  const tabPanel = document.getElementById("supporting-tab-panel");
  const tabButtons = document.querySelectorAll(".tool-tab");
  const panicBtn = document.getElementById("panic-btn");
  const recoverySection = document.getElementById("recovery-section");
  const closeRecoveryBtn = document.getElementById("close-recovery-btn");
  const whatHappenedGrid = document.getElementById("what-happened-grid");
  const recoveryStepsContainer = document.getElementById("recovery-steps-container");

  let latestAnalysis = null;
  let activeTab = "xray";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderSectionHeader(container, title, sourceText) {
    const header = el("div", "feature-header");
    header.appendChild(el("h3", "feature-title", title));
    header.appendChild(el("span", "source-note", `Source: ${sourceText}`));
    container.appendChild(header);
  }

  function renderScamXRay(data, container) {
    const xray = data.scam_xray;
    if (!xray) return;

    const sources = Array.from(new Set((xray.triggers || []).map((t) => t.source)));
    renderSectionHeader(
      container,
      "Scam X-Ray: Words That Try to Trick You",
      sources.length ? sources.join(" + ") : "rule-based"
    );

    container.appendChild(el("p", "subtext", xray.summary));

    const preview = el("div", "xray-preview");
    const text = xray.original_text || "";
    const triggers = xray.triggers || [];
    let cursor = 0;

    triggers.forEach((trig) => {
      if (trig.start > cursor) {
        preview.appendChild(document.createTextNode(text.slice(cursor, trig.start)));
      }
      const mark = el(
        "mark",
        `xray-mark xray-${trig.severity || "medium"}`,
        trig.display_phrase || text.slice(trig.start, trig.end)
      );
      mark.title = `${trig.category}: ${trig.reason}`;
      preview.appendChild(mark);
      cursor = trig.end;
    });
    if (cursor < text.length) {
      preview.appendChild(document.createTextNode(text.slice(cursor)));
    }
    container.appendChild(preview);

    if (triggers.length > 0) {
      const list = el("ul", "xray-list");
      triggers.forEach((trig) => {
        const item = el("li", "xray-item");
        const top = el("div", "xray-item-top");
        top.appendChild(el("span", "xray-quote", `"${trig.display_phrase}"`));
        top.appendChild(el("span", "pill pill-warn", trig.category));
        item.appendChild(top);
        item.appendChild(el("p", "xray-reason", trig.reason));
        list.appendChild(item);
      });
      container.appendChild(list);
    }
  }

  function renderPressureMeter(data, container) {
    const meter = data.pressure_meter;
    if (!meter || !meter.dimensions) return;

    const sources = Array.from(new Set(meter.dimensions.map((d) => d.source)));
    renderSectionHeader(
      container,
      "Pressure Meter: How the Message Pushes You",
      sources.join(" + ")
    );

    container.appendChild(
      el("p", "subtext", "Scores out of 100 based on exact words found in the message.")
    );

    const grid = el("div", "pressure-grid");
    meter.dimensions.forEach((dim) => {
      const row = el("div", "pressure-row");

      const top = el("div", "pressure-top");
      const icon = dim.score >= 70 ? "🛑" : dim.score >= 30 ? "⚠️" : "✅";
      top.appendChild(el("strong", "", `${icon} ${dim.label}`));
      top.appendChild(el("span", "pressure-score", `${dim.score} / 100`));
      row.appendChild(top);

      const track = el("div", "pressure-track");
      const fill = el("div", "pressure-fill");
      fill.style.width = `${dim.score}%`;
      if (dim.score >= 70) fill.classList.add("fill-high");
      else if (dim.score >= 30) fill.classList.add("fill-med");
      else fill.classList.add("fill-low");
      track.appendChild(fill);
      row.appendChild(track);

      const evWrap = el("div", "pressure-evidence");
      if (dim.evidence && dim.evidence.length > 0) {
        dim.evidence.forEach((quote) => {
          evWrap.appendChild(el("span", "evidence-quote", `"${quote}"`));
        });
      } else {
        evWrap.appendChild(el("span", "evidence-none", "No pressure words found"));
      }
      row.appendChild(evWrap);
      grid.appendChild(row);
    });

    container.appendChild(grid);
  }

  function renderFamilyRescueCard(data, container) {
    const rescue = data.family_rescue_card;
    if (!rescue || !rescue.languages) return;

    renderSectionHeader(
      container,
      "Family Rescue Card: Warn Relatives in 1 Tap",
      rescue.source || "rule-based"
    );

    container.appendChild(
      el("p", "subtext", "Choose a language and copy or share this short warning with family.")
    );

    const langBar = el("div", "lang-tabs");
    const msgBox = el("div", "rescue-box");
    const titleEl = el("h4", "rescue-title", "");
    const bodyEl = el("p", "rescue-body", "");
    msgBox.appendChild(titleEl);
    msgBox.appendChild(bodyEl);

    let currentLang = "en";

    function updateLang(lang) {
      currentLang = lang;
      const entry = rescue.languages[lang] || rescue.languages.en;
      titleEl.textContent = entry.title;
      bodyEl.textContent = entry.message;
      langBar.querySelectorAll(".lang-tab").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.lang === lang);
      });
    }

    ["en", "hi", "kn"].forEach((code) => {
      if (!rescue.languages[code]) return;
      const btn = el("button", "lang-tab", rescue.languages[code].language);
      btn.type = "button";
      btn.dataset.lang = code;
      btn.addEventListener("click", () => updateLang(code));
      langBar.appendChild(btn);
    });

    const actions = el("div", "rescue-actions");
    const copyBtn = el("button", "btn btn-primary btn-lg", "📋 Copy Warning");
    copyBtn.type = "button";
    const statusText = el("span", "copy-feedback", "");

    copyBtn.addEventListener("click", async () => {
      const entry = rescue.languages[currentLang];
      try {
        await navigator.clipboard.writeText(`${entry.title}\n\n${entry.message}`);
        statusText.textContent = "Copied!";
      } catch (_) {
        statusText.textContent = "Please select and copy the text above.";
      }
      setTimeout(() => {
        statusText.textContent = "";
      }, 3000);
    });

    const shareBtn = el("button", "btn btn-secondary btn-lg", "Share");
    shareBtn.type = "button";
    shareBtn.addEventListener("click", async () => {
      const entry = rescue.languages[currentLang];
      const text = `${entry.title}\n\n${entry.message}`;
      if (navigator.share) {
        try {
          await navigator.share({ title: entry.title, text });
          return;
        } catch (_) {
          // Fallback to clipboard
        }
      }
      try {
        await navigator.clipboard.writeText(text);
        statusText.textContent = "Copied for WhatsApp / SMS!";
      } catch (_) {
        statusText.textContent = "Copy the warning above to share.";
      }
      setTimeout(() => {
        statusText.textContent = "";
      }, 3000);
    });

    actions.appendChild(copyBtn);
    actions.appendChild(shareBtn);
    actions.appendChild(statusText);

    container.appendChild(langBar);
    container.appendChild(msgBox);
    container.appendChild(actions);

    updateLang("en");
  }

  function renderActiveTab() {
    if (!latestAnalysis || !tabPanel) return;
    tabPanel.replaceChildren();

    tabButtons.forEach((btn) => {
      const isCurrent = btn.dataset.tab === activeTab;
      btn.classList.toggle("active", isCurrent);
      btn.setAttribute("aria-selected", isCurrent ? "true" : "false");
    });

    if (activeTab === "xray") {
      renderScamXRay(latestAnalysis, tabPanel);
    } else if (activeTab === "pressure") {
      renderPressureMeter(latestAnalysis, tabPanel);
    } else {
      renderFamilyRescueCard(latestAnalysis, tabPanel);
    }
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeTab = btn.dataset.tab || "xray";
      renderActiveTab();
    });
  });

  // On-demand "I Already Did It" flow: ask what happened first
  function getSelectedHappenedActions() {
    if (!whatHappenedGrid) return [];
    return Array.from(whatHappenedGrid.querySelectorAll("input:checked")).map((cb) => cb.value);
  }

  function renderRecoverySteps(checklist) {
    recoveryStepsContainer.replaceChildren();
    if (!checklist || !checklist.steps) return;

    recoveryStepsContainer.classList.remove("hidden");

    const helplineBanner = el(
      "div",
      "helpline-banner",
      "📞 India Fraud Helpline: Call 1930 right away and report at cybercrime.gov.in"
    );
    recoveryStepsContainer.appendChild(helplineBanner);

    const progressEl = el(
      "p",
      "recovery-progress",
      `0 of ${checklist.steps.length} steps done`
    );
    recoveryStepsContainer.appendChild(progressEl);

    const list = el("ul", "recovery-list");
    checklist.steps.forEach((step) => {
      const li = el("li", "recovery-item");
      const label = el("label", "recovery-label");
      const checkbox = el("input", "recovery-checkbox");
      checkbox.type = "checkbox";

      checkbox.addEventListener("change", () => {
        li.classList.toggle("done", checkbox.checked);
        const doneCount = list.querySelectorAll("input:checked").length;
        progressEl.textContent = `${doneCount} of ${checklist.steps.length} steps done`;
      });

      const content = el("div", "recovery-content");
      const top = el("div", "recovery-top");
      top.appendChild(el("span", "pill pill-warn", step.priority));
      top.appendChild(el("strong", "", step.title));
      content.appendChild(top);
      content.appendChild(el("p", "recovery-detail", step.detail));

      label.appendChild(checkbox);
      label.appendChild(content);
      li.appendChild(label);
      list.appendChild(li);
    });

    recoveryStepsContainer.appendChild(list);
  }

  async function refreshRecoveryFromSelection() {
    const actions = getSelectedHappenedActions();
    if (actions.length === 0) {
      recoveryStepsContainer.replaceChildren();
      recoveryStepsContainer.classList.add("hidden");
      return;
    }

    try {
      const resp = await fetch("/api/recovery", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actions }),
      });
      if (!resp.ok) return;
      const data = await resp.json();
      renderRecoverySteps(data.recovery_checklist);
    } catch (_) {
      // Ignore network error
    }
  }

  if (whatHappenedGrid) {
    whatHappenedGrid.querySelectorAll("input").forEach((cb) => {
      cb.addEventListener("change", () => {
        cb.closest(".happened-option").classList.toggle("selected", cb.checked);
        refreshRecoveryFromSelection();
      });
    });
  }

  if (panicBtn) {
    panicBtn.addEventListener("click", () => {
      recoverySection.classList.remove("hidden");
      recoverySection.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  if (closeRecoveryBtn) {
    closeRecoveryBtn.addEventListener("click", () => {
      recoverySection.classList.add("hidden");
    });
  }

  window.FraudShieldFeaturesHook = function (data, container) {
    latestAnalysis = data;
    activeTab = "xray";
    container.classList.remove("hidden");
    renderActiveTab();
  };
})();
