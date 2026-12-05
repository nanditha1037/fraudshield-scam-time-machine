"""Core Scam Time Machine analyzer combining rule-based checks and Gemini AI."""

from __future__ import annotations

from typing import Any, Callable

from fraudshield.config import Settings, get_settings
from fraudshield.features import (
    build_family_rescue_card,
    build_pressure_meter,
    build_recovery_checklist,
    build_rule_based_xray,
    merge_xray_findings,
)
from fraudshield.gemini_client import call_gemini
from fraudshield.rules import build_rule_based_timeline, detect_signals
from fraudshield.validator import GeminiValidationError, validate_gemini_payload

SAFETY_DISCLAIMER = (
    "FraudShield never promises a message is 100% safe. "
    "Always verify independently through official apps, websites, or printed card numbers."
)


def _assessment_from_rules(signals: dict[str, Any]) -> dict[str, Any]:
    status = signals["status"]
    if status == "high_risk_signals":
        headline = f"{signals['risk_icon']} High Risk: {signals['scam_type']}"
        summary = (
            "Multiple scam signs matched. Choose a 'What if I...' path below to see what happens next."
        )
    elif status == "moderate_risk_signals":
        headline = f"{signals['risk_icon']} Be Careful: {signals['scam_type']}"
        summary = (
            "Some suspicious signs matched. Check the predicted path below before you act."
        )
    else:
        headline = f"{signals['risk_icon']} No Strong Scam Signs Found — Still Verify"
        summary = (
            "No fake links, fee asks, or OTP requests matched. Never assume any message is 100% safe."
        )

    return {
        "status": status,
        "risk_icon": signals["risk_icon"],
        "risk_label": signals["risk_label"],
        "headline": headline,
        "summary": summary,
        "scam_type": signals["scam_type"],
        "what_scammer_wants": signals["what_scammer_wants"],
        "one_thing_to_do_now": signals["one_thing_to_do_now"],
        "warning_signs": signals["warning_signs"],
        "confidence_note": "Predicted, not certain",
        "sources": ["rule-based"],
    }


def _merge_gemini_timeline(
    gemini_data: dict[str, Any],
    signals: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Combine validated Gemini timeline with rule-based context and source labels."""
    rule_status = signals["status"]
    ai_status = gemini_data["assessment"]["status"]

    # Never allow Gemini to erase concrete rule-based vectors (e.g., detected phishing URL + OTP)
    if rule_status == "high_risk_signals" and ai_status == "no_strong_scam_signals":
        raise GeminiValidationError("AI downgraded concrete high-risk rule signals to low-signal.")

    final_status = ai_status if rule_status == "no_strong_scam_signals" else rule_status
    if final_status == "no_strong_scam_signals":
        # Enforce no invented scam timeline for genuine/low-signal messages
        branches = [b for b in gemini_data["branches"] if b["id"] == "verify_safely"]
        if not branches:
            rule_tl = build_rule_based_timeline(signals, is_generic_fallback=False)
            branches = rule_tl["branches"]
        mode = "no_scam_timeline"
        mode_label = "No Scam Timeline Predicted (Rule-Based + Gemini AI)"
    else:
        branches = gemini_data["branches"]
        # Ensure verify_safely branch is always present as the safe off-ramp
        if not any(b["id"] == "verify_safely" for b in branches):
            safe_tl = build_rule_based_timeline(
                {**signals, "status": "no_strong_scam_signals"},
                is_generic_fallback=False,
            )
            branches.append(safe_tl["branches"][0])
        mode = "hybrid"
        mode_label = "Hybrid Timeline (Rule-Based + Gemini AI)"

    choice_defaults = {
        "click_link": "I click the link",
        "share_otp": "I share OTP",
        "pay": "I pay",
        "install_app": "I install the app",
        "verify_safely": "I verify first",
    }
    learned_defaults = {
        "click_link": "What you learned: Never open links in unexpected SMS or WhatsApp messages.",
        "share_otp": "What you learned: Never share an OTP — real staff never ask for it.",
        "pay": "What you learned: Never pay an upfront fee to get a prize, refund, or job.",
        "install_app": "What you learned: Never install apps or share your screen from a chat.",
        "verify_safely": "What you learned: Checking directly in the official app keeps you safe.",
    }

    annotated_branches: list[dict[str, Any]] = []
    for branch in branches:
        bid = branch["id"]
        in_rules = bid in signals["relevant_branches"]
        branch_source = "rule-based + gemini" if in_rules else "gemini"
        annotated_steps = []
        for step in branch["steps"]:
            annotated_steps.append({**step, "source": branch_source})
        annotated_branches.append(
            {
                **branch,
                "choice_label": branch.get("choice_label") or choice_defaults.get(bid, f"What if I {branch['label']}?"),
                "what_you_learned": branch.get("what_you_learned") or learned_defaults.get(bid, "What you learned: Pause and check through an official app."),
                "prediction_label": "Predicted, not certain",
                "source": branch_source,
                "steps": annotated_steps,
            }
        )

    now_node = {
        **gemini_data["now_node"],
        "source": "rule-based + gemini",
    }

    risk_map = {
        "high_risk_signals": ("🛑", "High Risk"),
        "moderate_risk_signals": ("⚠️", "Be Careful (Medium Risk)"),
        "no_strong_scam_signals": ("✅", "Low Signal (Never 100% Safe)"),
    }
    risk_icon, risk_label = risk_map[final_status]

    assessment = {
        "status": final_status,
        "risk_icon": risk_icon,
        "risk_label": risk_label,
        "headline": gemini_data["assessment"]["headline"],
        "summary": gemini_data["assessment"]["summary"],
        "scam_type": gemini_data["assessment"]["scam_type"],
        "what_scammer_wants": gemini_data["assessment"].get("what_scammer_wants") or signals["what_scammer_wants"],
        "one_thing_to_do_now": gemini_data["assessment"].get("one_thing_to_do_now") or signals["one_thing_to_do_now"],
        "warning_signs": gemini_data.get("warning_signs") or signals["warning_signs"],
        "confidence_note": "Predicted, not certain",
        "sources": ["rule-based", "gemini"],
    }

    timeline = {
        "mode": mode,
        "mode_label": mode_label,
        "prediction_label": "Predicted, not certain",
        "now_node": now_node,
        "branches": annotated_branches,
    }
    return assessment, timeline


def analyze_message(
    message_text: str,
    *,
    settings: Settings | None = None,
    gemini_caller: Callable[[str, dict[str, Any], Settings], tuple[str | None, str, str]] = call_gemini,
) -> dict[str, Any]:
    """Analyze a suspicious SMS/WhatsApp message in memory without storing it."""
    active_settings = settings or get_settings()
    cleaned = message_text.strip()
    if not cleaned:
        raise ValueError("Please paste an SMS or WhatsApp message to analyze.")
    if len(cleaned) > active_settings.max_message_chars:
        raise ValueError(
            f"Message is too long (max {active_settings.max_message_chars} characters)."
        )

    signals = detect_signals(cleaned)
    rule_xray = build_rule_based_xray(cleaned, signals)
    raw_json, gemini_status, gemini_note = gemini_caller(cleaned, signals, active_settings)
    gemini_used = False
    gemini_xray = None
    gemini_pressure = None

    if raw_json is not None and gemini_status == "ok":
        try:
            validated = validate_gemini_payload(raw_json)
            assessment, timeline = _merge_gemini_timeline(validated, signals)
            gemini_xray = validated.get("xray_triggers")
            gemini_pressure = validated.get("pressure_meter")
            gemini_used = True
        except GeminiValidationError as exc:
            gemini_status = "validation_failed"
            gemini_note = (
                f"Gemini output failed JSON/safety validation ({exc}); "
                "showing rule-based results and generic fallback timeline."
            )
            assessment = _assessment_from_rules(signals)
            timeline = build_rule_based_timeline(
                signals,
                is_generic_fallback=(signals["status"] != "no_strong_scam_signals"),
            )
    else:
        assessment = _assessment_from_rules(signals)
        timeline = build_rule_based_timeline(
            signals,
            is_generic_fallback=(signals["status"] != "no_strong_scam_signals"),
        )

    scam_xray_triggers = merge_xray_findings(cleaned, rule_xray, gemini_xray)
    pressure_meter = build_pressure_meter(cleaned, signals, gemini_pressure)
    family_rescue_card = build_family_rescue_card(signals, assessment["scam_type"])
    recovery_checklist = build_recovery_checklist(signals)

    return {
        "prediction_disclaimer": "Predicted, not certain",
        "safety_promise_disclaimer": SAFETY_DISCLAIMER,
        "message_stats": {
            "char_count": len(cleaned),
            "urls_detected": signals["urls_detected"],
            "links_opened": False,
        },
        "assessment": assessment,
        "timeline": timeline,
        "scam_xray": {
            "original_text": cleaned,
            "triggers": scam_xray_triggers,
            "summary": (
                f"{len(scam_xray_triggers)} trigger phrase(s) highlighted with reasons."
                if scam_xray_triggers
                else "No strong trigger phrases highlighted by rules — still verify independently."
            ),
        },
        "pressure_meter": pressure_meter,
        "family_rescue_card": family_rescue_card,
        "recovery_checklist": recovery_checklist,
        "analysis_meta": {
            "gemini_used": gemini_used,
            "gemini_status": gemini_status,
            "gemini_note": gemini_note,
            "message_stored": False,
        },
    }
