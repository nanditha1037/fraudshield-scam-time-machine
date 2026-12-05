(function () {
  "use strict";

  const form = document.getElementById("analyze-form");
  const messageInput = document.getElementById("message-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const clearBtn = document.getElementById("clear-btn");
  const charCounter = document.getElementById("char-counter");
  const sampleButtonsContainer = document.getElementById("sample-buttons");
  const loadingBanner = document.getElementById("loading-banner");
  const errorBanner = document.getElementById("error-banner");

  const timelineStage = document.getElementById("timeline-stage");
  const statusPill = document.getElementById("status-pill");
  const modePill = document.getElementById("mode-pill");
  const sourcePill = document.getElementById("source-pill");
  const assessmentHeadline = document.getElementById("assessment-headline");
  const scamTypeText = document.getElementById("scam-type-text");
  const intentLabel = document.getElementById("intent-label");
  const whatScammerWants = document.getElementById("what-scammer-wants");
  const oneThingNow = document.getElementById("one-thing-now");
  const safetyDisclaimer = document.getElementById("safety-disclaimer");
  const urlsDetectedRow = document.getElementById("urls-detected-row");
  const geminiStatusNote = document.getElementById("gemini-status-note");
  const lowSignalNote = document.getElementById("low-signal-note");

  const phoneSimulationSection = document.getElementById("phone-simulation-section");
  const branchFilterBar = document.getElementById("branch-filter-bar");
  const phoneScreen = document.getElementById("phone-screen");
  const timelineRiskMeter = document.getElementById("timeline-risk-meter");
  const timelineRiskLabel = document.getElementById("timeline-risk-label");
  const timelineRiskPct = document.getElementById("timeline-risk-pct");
  const timelineRiskFill = document.getElementById("timeline-risk-fill");
  const interactiveBody = document.getElementById("interactive-timeline-body");
  const supportingFeatures = document.getElementById("supporting-features");

  const PATH_CARD_META = {
    click_link: { icon: "🔗", title: "I click the link", hint: "See where the link leads" },
    pay: { icon: "💸", title: "I pay", hint: "See what happens after paying" },
    share_otp: { icon: "🔑", title: "I share OTP", hint: "See what happens with your code" },
    install_app: { icon: "📱", title: "I install the app", hint: "See what the app can access" },
    verify_safely: { icon: "🛡️", title: "I verify first", hint: "Check safely in official app" },
  };

  let currentAnalysis = null;
  let selectedBranchId = null;
  let revealedSteps = 1;
  let brokenAtStep = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function updateCharCount() {
    if (charCounter && messageInput) {
      charCounter.textContent = `${messageInput.value.length} / 2500`;
    }
  }

  function showError(msg) {
    if (!errorBanner) return;
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function clearError() {
    if (!errorBanner) return;
    errorBanner.textContent = "";
    errorBanner.classList.add("hidden");
  }

  function resetView() {
    clearError();
    currentAnalysis = null;
    selectedBranchId = null;
    revealedSteps = 1;
    brokenAtStep = null;
    if (timelineStage) timelineStage.classList.add("hidden");
    if (lowSignalNote) lowSignalNote.classList.add("hidden");
    if (phoneSimulationSection) phoneSimulationSection.classList.remove("hidden");
    if (supportingFeatures) supportingFeatures.classList.add("hidden");
    if (timelineRiskMeter) timelineRiskMeter.classList.add("hidden");
    if (phoneScreen) {
      phoneScreen.className = "phone-screen";
      phoneScreen.replaceChildren();
    }
    if (interactiveBody) interactiveBody.replaceChildren();
    if (branchFilterBar) branchFilterBar.replaceChildren();
  }

  async function loadSamples() {
    if (!sampleButtonsContainer) return;
    try {
      const resp = await fetch("/api/samples");
      if (!resp.ok) return;
      const data = await resp.json();
      sampleButtonsContainer.replaceChildren();
      (data.samples || []).forEach((sample) => {
        const btn = el("button", "btn btn-sample", sample.label);
        btn.type = "button";
        btn.title = sample.category || sample.label;
        btn.addEventListener("click", () => {
          if (messageInput) {
            messageInput.value = sample.text;
            updateCharCount();
          }
          runAnalysis(sample.text);
        });
        sampleButtonsContainer.appendChild(btn);
      });
    } catch (err) {
      console.error("Failed to preload samples:", err);
    }
  }

  function renderAssessment(data) {
    const assessment = data.assessment || {};
    const timeline = data.timeline || {};
    const stats = data.message_stats || {};
    const meta = data.analysis_meta || {};

    if (statusPill) {
      statusPill.className = "pill";
      if (assessment.status === "high_risk_signals") {
        statusPill.classList.add("pill-danger");
        statusPill.textContent = `${assessment.risk_icon || "🛑"} ${assessment.risk_label || "High Risk"}`;
      } else if (assessment.status === "moderate_risk_signals") {
        statusPill.classList.add("pill-warn");
        statusPill.textContent = `${assessment.risk_icon || "⚠️"} ${assessment.risk_label || "Be Careful"}`;
      } else {
        statusPill.classList.add("pill-safe");
        statusPill.textContent = `${assessment.risk_icon || "✅"} ${assessment.risk_label || "Low Signal (Never 100% Safe)"}`;
      }
    }

    const isLowSignal = assessment.status === "no_strong_scam_signals";
    if (intentLabel) {
      intentLabel.textContent = isLowSignal ? "Sender's intent" : "What the scammer wants";
    }
    if (lowSignalNote) {
      lowSignalNote.classList.toggle("hidden", !isLowSignal);
    }
    if (phoneSimulationSection) {
      phoneSimulationSection.classList.toggle("hidden", isLowSignal);
    }

    if (modePill) modePill.textContent = timeline.mode_label || "Timeline";
    if (sourcePill) sourcePill.textContent = `Source: ${(assessment.sources || ["rule-based"]).join(" + ")}`;
    if (assessmentHeadline) assessmentHeadline.textContent = assessment.headline || "";
    if (scamTypeText) scamTypeText.textContent = assessment.scam_type || "Suspicious Message";
    if (whatScammerWants) whatScammerWants.textContent = assessment.what_scammer_wants || assessment.summary || "";
    if (oneThingNow) {
      oneThingNow.textContent =
        assessment.one_thing_to_do_now ||
        (timeline.now_node && timeline.now_node.break_chain_action) ||
        "";
    }
    if (safetyDisclaimer) safetyDisclaimer.textContent = data.safety_promise_disclaimer || "";

    if (urlsDetectedRow) {
      urlsDetectedRow.replaceChildren();
      if (stats.urls_detected && stats.urls_detected.length > 0) {
        urlsDetectedRow.classList.remove("hidden");
        urlsDetectedRow.appendChild(el("span", "", "Suspicious link (disabled for your safety): "));
        stats.urls_detected.forEach((u) => {
          urlsDetectedRow.appendChild(el("span", "defanged-url", u));
        });
      } else {
        urlsDetectedRow.classList.add("hidden");
      }
    }

    if (geminiStatusNote) {
      const showNote = meta.gemini_status !== "ok" && Boolean(meta.gemini_note);
      geminiStatusNote.textContent = showNote ? meta.gemini_note : "";
      geminiStatusNote.classList.toggle("hidden", !showNote);
    }
  }

  function buildHighlightedMessageNode(data) {
    const xray = (data && data.scam_xray) || {};
    const text = xray.original_text || "";
    const triggers = xray.triggers || [];
    const wrap = el("div", "phone-sms-bubble");

    let cursor = 0;
    triggers.forEach((trig) => {
      if (trig.start > cursor) {
        wrap.appendChild(document.createTextNode(text.slice(cursor, trig.start)));
      }
      const mark = el(
        "mark",
        `xray-mark xray-${trig.severity || "medium"}`,
        trig.display_phrase || text.slice(trig.start, trig.end)
      );
      mark.title = `${trig.category}: ${trig.reason}`;
      wrap.appendChild(mark);
      cursor = trig.end;
    });
    if (cursor < text.length) {
      wrap.appendChild(document.createTextNode(text.slice(cursor)));
    }
    return wrap;
  }

  function getStepIcon(stage, isSafeBranch) {
    if (isSafeBranch) {
      if (stage === "victim_action") return "🛡️";
      if (stage === "scammer_move") return "✅";
      return "🔒";
    }
    if (stage === "victim_action") return "👆";
    if (stage === "scammer_move") return "🕵️";
    return "💥";
  }

  function renderPhoneMockup(branch) {
    if (!phoneScreen) return;
    phoneScreen.replaceChildren();
    phoneScreen.className = "phone-screen";

    const topBar = el("div", "phone-topbar");
    topBar.appendChild(el("span", "sim-tag", "SIMULATION"));

    // Scene 0: Message preview with suspicious phrases highlighted
    if (!branch) {
      topBar.appendChild(el("span", "sim-scene-label", "Incoming Message"));
      phoneScreen.appendChild(topBar);

      const senderRow = el("div", "phone-sender-row");
      senderRow.appendChild(el("span", "phone-avatar", "💬"));
      senderRow.appendChild(el("span", "phone-sender-name", "Generic Message Preview"));
      phoneScreen.appendChild(senderRow);

      phoneScreen.appendChild(buildHighlightedMessageNode(currentAnalysis));

      const triggers = (currentAnalysis && currentAnalysis.scam_xray && currentAnalysis.scam_xray.triggers) || [];
      phoneScreen.appendChild(
        el(
          "p",
          "phone-caption",
          triggers.length > 0
            ? `${triggers.length} suspicious phrase(s) highlighted above. Pick a path card to simulate what happens next.`
            : "No obvious trap phrases highlighted. Tap 'I verify first' to check safely."
        )
      );
      return;
    }

    const isSafeBranch = branch.risk_level === "safe_action" || branch.id === "verify_safely";
    const steps = branch.steps || [];
    const currentStepIdx = brokenAtStep !== null ? brokenAtStep : Math.min(revealedSteps - 1, steps.length - 1);
    const step = steps[currentStepIdx];

    // Broken Chain: turn the phone screen GREEN!
    if (brokenAtStep !== null && !isSafeBranch) {
      phoneScreen.classList.add("screen-broken");
      topBar.appendChild(el("span", "sim-scene-label", "CHAIN BROKEN"));
      phoneScreen.appendChild(topBar);

      const safePanel = el("div", "phone-broken-panel");
      safePanel.appendChild(el("div", "phone-broken-icon", "🛡️"));
      safePanel.appendChild(el("h3", "phone-broken-title", "Scam Stopped Safely!"));
      safePanel.appendChild(el("div", "phone-snap-tag", "✂️ TIMELINE SNAPPED"));
      const cleanAction = ((step && step.break_chain_action) || "").replace(/^Break the chain here:\s*/i, "");
      safePanel.appendChild(el("p", "phone-broken-action", cleanAction));
      phoneScreen.appendChild(safePanel);
      return;
    }

    if (isSafeBranch) {
      phoneScreen.classList.add("screen-safe");
    } else if (currentStepIdx === 2) {
      phoneScreen.classList.add("screen-danger");
    }

    topBar.appendChild(el("span", "sim-scene-label", `Scene ${currentStepIdx + 1} of ${steps.length}`));
    phoneScreen.appendChild(topBar);

    // Strictly generic illustrative scene card — NO real logos, NO input fields, NO clickable links
    const sceneBox = el("div", `phone-scene-card ${isSafeBranch ? "scene-safe" : "scene-risk"}`);
    sceneBox.appendChild(el("div", "phone-scene-icon", getStepIcon(step.stage, isSafeBranch)));
    sceneBox.appendChild(el("span", "phone-scene-stage", step.stage_label || `Scene ${currentStepIdx + 1}`));
    sceneBox.appendChild(el("h3", "phone-scene-title", step.title));
    sceneBox.appendChild(el("p", "phone-scene-desc", step.summary));
    sceneBox.appendChild(
      el(
        "div",
        "phone-sim-disclaimer",
        "Safe mock scene — no real brand logos, no inputs, no links."
      )
    );
    phoneScreen.appendChild(sceneBox);
  }

  function updateRiskMeter(branch) {
    if (!timelineRiskMeter || !timelineRiskLabel || !timelineRiskPct || !timelineRiskFill) return;
    if (!branch) {
      timelineRiskMeter.classList.add("hidden");
      return;
    }

    timelineRiskMeter.classList.remove("hidden", "meter-safe", "meter-warn", "meter-danger");
    timelineRiskFill.className = "timeline-risk-fill";

    const isSafeBranch = branch.risk_level === "safe_action" || branch.id === "verify_safely";
    if (isSafeBranch) {
      timelineRiskMeter.classList.add("meter-safe");
      timelineRiskFill.classList.add("risk-green");
      timelineRiskFill.style.width = "14%";
      timelineRiskLabel.textContent = "🛡️ Safe Check — Risk Stays Low";
      timelineRiskPct.textContent = "0% Danger";
      return;
    }

    if (brokenAtStep !== null) {
      timelineRiskMeter.classList.add("meter-safe");
      timelineRiskFill.classList.add("risk-green");
      timelineRiskFill.style.width = "100%";
      timelineRiskLabel.textContent = "🟢 Chain Broken — You Are Safe";
      timelineRiskPct.textContent = "0% Danger";
      return;
    }

    const levels = [
      { pct: 35, label: "⚠️ Scene 1: Risk Rising — Easy to Stop Now", cls: "risk-amber", box: "meter-warn" },
      { pct: 70, label: "🚨 Scene 2: High Danger — Scammer Acting Fast", cls: "risk-orange", box: "meter-danger" },
      { pct: 100, label: "🛑 Scene 3: Severe Harm — Money or Account Hit", cls: "risk-red", box: "meter-danger" },
    ];
    const current = levels[Math.min(revealedSteps - 1, levels.length - 1)];
    timelineRiskMeter.classList.add(current.box);
    timelineRiskFill.classList.add(current.cls);
    timelineRiskFill.style.width = `${current.pct}%`;
    timelineRiskLabel.textContent = current.label;
    timelineRiskPct.textContent = `${current.pct}% Danger`;
  }

  function renderPathCards(branches) {
    if (!branchFilterBar) return;
    branchFilterBar.replaceChildren();

    branches.forEach((branch) => {
      const isSafe = branch.risk_level === "safe_action" || branch.id === "verify_safely";
      const meta = PATH_CARD_META[branch.id] || {
        icon: isSafe ? "🛡️" : "⚠️",
        title: branch.choice_label || branch.label,
        hint: "Play scene",
      };

      const cardBtn = el(
        "button",
        `path-card ${isSafe ? "path-safe" : "path-risk"} ${branch.id === selectedBranchId ? "active" : ""}`
      );
      cardBtn.type = "button";
      cardBtn.dataset.branchId = branch.id;
      cardBtn.setAttribute("role", "tab");
      cardBtn.setAttribute("aria-selected", branch.id === selectedBranchId ? "true" : "false");

      cardBtn.appendChild(el("span", "path-card-icon", meta.icon));
      const textWrap = el("span", "path-card-text");
      textWrap.appendChild(el("span", "path-card-title", meta.title));
      textWrap.appendChild(el("span", "path-card-hint", meta.hint));
      cardBtn.appendChild(textWrap);

      cardBtn.addEventListener("click", () => {
        selectedBranchId = branch.id;
        revealedSteps = 1;
        brokenAtStep = null;
        renderPathCards(branches);
        renderActiveBranch();
      });

      branchFilterBar.appendChild(cardBtn);
    });
  }

  function renderWarningSignsBox(container) {
    const signs = (currentAnalysis && currentAnalysis.assessment && currentAnalysis.assessment.warning_signs) || [];
    if (signs.length === 0) return;

    const box = el("div", "warning-signs-box");
    box.appendChild(el("h3", "warning-signs-title", "⚠️ Three Warning Signs to Remember"));
    const list = el("ol", "warning-signs-list");
    signs.slice(0, 3).forEach((sign) => {
      list.appendChild(el("li", "", sign));
    });
    box.appendChild(list);
    container.appendChild(box);
  }

  function renderActiveBranch() {
    if (!interactiveBody) return;
    interactiveBody.replaceChildren();

    const branches = (currentAnalysis && currentAnalysis.timeline && currentAnalysis.timeline.branches) || [];
    const branch = branches.find((b) => b.id === selectedBranchId) || null;

    renderPhoneMockup(branch);
    updateRiskMeter(branch);

    if (!branch) {
      const promptBox = el("div", "select-path-prompt");
      promptBox.appendChild(el("span", "prompt-icon", "👈"));
      promptBox.appendChild(
        el("p", "", "Look at the highlighted words on the phone, then pick a path card above to live the scene safely.")
      );
      interactiveBody.appendChild(promptBox);
      return;
    }

    const isSafeBranch = branch.risk_level === "safe_action" || branch.id === "verify_safely";
    const steps = branch.steps || [];
    const meta = PATH_CARD_META[branch.id] || { icon: "⚠️", title: branch.label };

    const branchTop = el("div", "active-branch-meta");
    branchTop.appendChild(el("strong", "active-branch-title", `${meta.icon} Path: ${meta.title}`));
    branchTop.appendChild(el("span", "source-note", `Source: ${branch.source || "rule-based"}`));
    interactiveBody.appendChild(branchTop);

    const stepper = el("div", "stepper-track");

    for (let i = 0; i < Math.min(revealedSteps, steps.length); i++) {
      if (i > 0) {
        stepper.appendChild(el("div", "step-arrow", "↓"));
      }

      const step = steps[i];
      const isCutHere = brokenAtStep === i;
      const stepIcon = getStepIcon(step.stage, isSafeBranch);

      const card = el(
        "article",
        `step-card stage-${step.stage} ${isCutHere ? "step-stopped" : ""}`
      );

      const headerRow = el("div", "step-header-row");
      headerRow.appendChild(
        el("div", `step-icon-circle ${isSafeBranch ? "icon-safe" : "icon-risk"}`, stepIcon)
      );

      const titleCol = el("div", "step-title-col");
      titleCol.appendChild(el("span", "stage-badge", step.stage_label || `Scene ${i + 1}`));
      titleCol.appendChild(el("h3", "node-title", step.title));
      headerRow.appendChild(titleCol);
      card.appendChild(headerRow);

      // One-line explanation
      card.appendChild(el("p", "node-summary", step.summary));

      const tactic = el("div", "tactic-box");
      tactic.appendChild(el("strong", "", "Why this works: "));
      tactic.appendChild(document.createTextNode(step.manipulation_tactic || ""));
      card.appendChild(tactic);

      if (!isSafeBranch) {
        const breakBtn = el(
          "button",
          `btn break-chain-red-btn ${isCutHere ? "broken" : ""}`,
          isCutHere ? "🟢 Chain Broken — Safe Action Shown" : "🛑 BREAK THE CHAIN"
        );
        breakBtn.type = "button";
        breakBtn.addEventListener("click", () => {
          brokenAtStep = isCutHere ? null : i;
          renderActiveBranch();
        });
        card.appendChild(breakBtn);
      }

      if (isCutHere) {
        const snapVisual = el("div", "snap-divider");
        snapVisual.appendChild(el("span", "snap-line", ""));
        snapVisual.appendChild(el("span", "snap-badge", "✂️ TIMELINE SNAPPED — SCAM STOPPED HERE"));
        snapVisual.appendChild(el("span", "snap-line", ""));
        card.appendChild(snapVisual);

        const cleanAction = (step.break_chain_action || "").replace(/^Break the chain here:\s*/i, "");
        const safeOutcome = el("div", "cut-banner");
        safeOutcome.appendChild(el("p", "cut-action-text", `✅ Safe action: ${cleanAction}`));
        card.appendChild(safeOutcome);
      } else if (isSafeBranch) {
        const cleanAction = (step.break_chain_action || "").replace(/^Break the chain here:\s*/i, "");
        card.appendChild(el("div", "safe-habit-box", `✅ ${cleanAction}`));
      }

      stepper.appendChild(card);

      if (isCutHere) {
        if (i < steps.length - 1) {
          stepper.appendChild(
            el(
              "div",
              "prevented-summary",
              `🛡️ Remaining ${steps.length - 1 - i} risky scene(s) stopped before any harm.`
            )
          );
        }
        break;
      }
    }

    interactiveBody.appendChild(stepper);

    const controls = el("div", "stepper-controls");
    if (brokenAtStep === null && revealedSteps < steps.length) {
      const nextBtn = el(
        "button",
        "btn btn-primary btn-lg next-step-btn",
        `Next: Scene ${revealedSteps + 1} of ${steps.length} →`
      );
      nextBtn.type = "button";
      nextBtn.addEventListener("click", () => {
        revealedSteps += 1;
        renderActiveBranch();
      });
      controls.appendChild(nextBtn);
    }

    if (revealedSteps > 1 || brokenAtStep !== null) {
      const replayBtn = el("button", "btn btn-secondary", "↺ Replay Path");
      replayBtn.type = "button";
      replayBtn.addEventListener("click", () => {
        revealedSteps = 1;
        brokenAtStep = null;
        renderActiveBranch();
      });
      controls.appendChild(replayBtn);
    }
    interactiveBody.appendChild(controls);

    if (brokenAtStep !== null || revealedSteps >= steps.length) {
      const learnedBox = el("div", "learned-box");
      learnedBox.appendChild(el("span", "learned-icon", "💡"));
      learnedBox.appendChild(
        el(
          "p",
          "learned-text",
          branch.what_you_learned || "What you learned: Pause and check directly inside the official app."
        )
      );
      interactiveBody.appendChild(learnedBox);
      renderWarningSignsBox(interactiveBody);
    }
  }

  function renderAnalysis(data) {
    currentAnalysis = data;
    const branches = (data.timeline && data.timeline.branches) || [];
    const isLowSignal = (data.assessment && data.assessment.status) === "no_strong_scam_signals";
    selectedBranchId = null;
    revealedSteps = 1;
    brokenAtStep = null;

    if (timelineStage) timelineStage.classList.remove("hidden");
    renderAssessment(data);
    if (!isLowSignal) {
      renderPathCards(branches);
      renderActiveBranch();
    } else {
      if (branchFilterBar) branchFilterBar.replaceChildren();
      if (interactiveBody) interactiveBody.replaceChildren();
      if (phoneScreen) phoneScreen.replaceChildren();
      if (timelineRiskMeter) timelineRiskMeter.classList.add("hidden");
    }

    if (typeof window.FraudShieldFeaturesHook === "function") {
      window.FraudShieldFeaturesHook(data, supportingFeatures);
    }
  }

  async function runAnalysis(text) {
    clearError();
    const trimmed = (text || "").trim();
    if (!trimmed) {
      showError("Please paste an SMS or WhatsApp message to check.");
      return;
    }

    if (analyzeBtn) {
      analyzeBtn.disabled = true;
      analyzeBtn.textContent = "Checking...";
    }
    if (loadingBanner) loadingBanner.classList.remove("hidden");
    if (timelineStage) timelineStage.classList.add("hidden");
    if (lowSignalNote) lowSignalNote.classList.add("hidden");
    if (phoneSimulationSection) phoneSimulationSection.classList.remove("hidden");
    if (supportingFeatures) supportingFeatures.classList.add("hidden");

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: trimmed }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || `Server error (HTTP ${resp.status}).`);
        return;
      }

      try {
        renderAnalysis(data);
        if (timelineStage) {
          timelineStage.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      } catch (renderErr) {
        console.error("FraudShield render error:", renderErr);
        showError("Display error while rendering results. Please hard-refresh (Ctrl+Shift+R).");
      }
    } catch (netErr) {
      console.error("FraudShield request error:", netErr);
      showError("Network or server error while checking the message.");
    } finally {
      if (loadingBanner) loadingBanner.classList.add("hidden");
      if (analyzeBtn) {
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Check What Happens Next";
      }
    }
  }

  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      runAnalysis(messageInput ? messageInput.value : "");
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (messageInput) messageInput.value = "";
      updateCharCount();
      resetView();
      if (messageInput) messageInput.focus();
    });
  }

  if (messageInput) {
    messageInput.addEventListener("input", updateCharCount);
  }

  updateCharCount();
  loadSamples();
})();
