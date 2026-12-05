"""Supporting Scam X-Ray feature (and subsequent features added incrementally)."""

from __future__ import annotations

import re
from typing import Any

from fraudshield.rules import (
    AUTHORITY_PATTERNS,
    DEFENSIVE_OTP_REGEX,
    FEAR_PATTERNS,
    GREED_PATTERNS,
    URGENCY_PATTERNS,
    URL_REGEX,
    VECTOR_PATTERNS,
    defang_url,
)


def build_rule_based_xray(text: str, signals: dict[str, Any]) -> list[dict[str, Any]]:
    """Find non-overlapping trigger phrases with exact offsets, reasons, and source."""
    raw_hits: list[dict[str, Any]] = []

    for match in URL_REGEX.finditer(text):
        raw_hits.append(
            {
                "start": match.start(),
                "end": match.end(),
                "phrase": match.group(0),
                "display_phrase": defang_url(match.group(0)),
                "category": "Unverified Link",
                "reason": "Links in unexpected SMS/WhatsApp messages often lead to lookalike phishing sites. Never open them.",
                "severity": "high",
                "source": "rule-based",
            }
        )

    # Active OTP / Pay / Install triggers
    defensive_spans = [m.span() for m in DEFENSIVE_OTP_REGEX.finditer(text)]

    def _inside_defensive(start: int, end: int) -> bool:
        return any(ds <= start and end <= de for ds, de in defensive_spans)

    for category, pattern, reason, sev in [
        ("OTP / Credential Ask", VECTOR_PATTERNS["otp"], "Real organizations never ask for OTP/PIN via chat links.", "high"),
        ("Payment / Fee Demand", VECTOR_PATTERNS["pay"], "Upfront fees or deposits are classic advance-fee hooks.", "high"),
        ("Remote App / APK", VECTOR_PATTERNS["install_app"], "Lets scammers watch your screen or read SMS OTPs.", "high"),
    ]:
        for match in pattern.finditer(text):
            if category == "OTP / Credential Ask" and _inside_defensive(match.start(), match.end()):
                continue
            raw_hits.append(
                {
                    "start": match.start(),
                    "end": match.end(),
                    "phrase": match.group(0),
                    "display_phrase": match.group(0),
                    "category": category,
                    "reason": reason,
                    "severity": sev,
                    "source": "rule-based",
                }
            )

    for category, patterns, sev in [
        ("Urgency", URGENCY_PATTERNS, "medium"),
        ("Fear / Threat", FEAR_PATTERNS, "high"),
        ("Greed / Bait", GREED_PATTERNS, "medium"),
        ("Authority Claim", AUTHORITY_PATTERNS, "medium"),
    ]:
        for pattern, reason in patterns:
            for match in pattern.finditer(text):
                # Do not flag a lone authority word in a genuinely clean informational notice
                if category == "Authority Claim" and signals["status"] == "no_strong_scam_signals":
                    continue
                raw_hits.append(
                    {
                        "start": match.start(),
                        "end": match.end(),
                        "phrase": match.group(0),
                        "display_phrase": match.group(0),
                        "category": category,
                        "reason": reason,
                        "severity": sev,
                        "source": "rule-based",
                    }
                )

    # Sort by start, preferring higher severity and longer matches on overlap
    sev_rank = {"high": 2, "medium": 1}
    raw_hits.sort(key=lambda h: (h["start"], -sev_rank.get(h["severity"], 0), -(h["end"] - h["start"])))

    resolved: list[dict[str, Any]] = []
    last_end = -1
    for hit in raw_hits:
        if hit["start"] >= last_end:
            resolved.append(hit)
            last_end = hit["end"]
    return resolved


def merge_xray_findings(
    text: str,
    rule_hits: list[dict[str, Any]],
    gemini_triggers: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Merge rule-based X-Ray triggers with verified substring matches from Gemini."""
    merged = [dict(item) for item in rule_hits]
    if not gemini_triggers:
        return merged

    lower_text = text.lower()
    for item in gemini_triggers:
        phrase = item["phrase"].strip()
        idx = lower_text.find(phrase.lower())
        if idx == -1:
            continue  # Ignore ungrounded AI phrases
        end = idx + len(phrase)

        # Check overlap with existing hits
        overlapped = False
        for existing in merged:
            if not (end <= existing["start"] or idx >= existing["end"]):
                existing["source"] = "rule-based + gemini"
                overlapped = True
                break
        if not overlapped:
            exact_slice = text[idx:end]
            display = defang_url(exact_slice) if re.match(r"(?i)https?://", exact_slice) else exact_slice
            merged.append(
                {
                    "start": idx,
                    "end": end,
                    "phrase": exact_slice,
                    "display_phrase": display,
                    "category": item.get("category", "AI Flagged Phrase"),
                    "reason": item["reason"],
                    "severity": "medium",
                    "source": "gemini",
                }
            )

    merged.sort(key=lambda h: h["start"])
    return merged


def build_pressure_meter(
    text: str,
    signals: dict[str, Any],
    gemini_pressure: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute urgency, fear, greed, and authority scores backed by quoted evidence."""
    lower_text = text.lower()

    dimensions = [
        ("urgency", "Urgency", signals["urgency_hits"], 40),
        ("fear", "Fear", signals["fear_hits"], 42),
        ("greed", "Greed", signals["greed_hits"], 40),
        ("authority", "Authority", signals["authority_hits"], 38),
    ]

    result_dims: list[dict[str, Any]] = []
    for key, label, hits, per_hit in dimensions:
        quotes: list[str] = []
        seen_lower: set[str] = set()
        for h in hits:
            q = h["quote"]
            if q.lower() not in seen_lower:
                seen_lower.add(q.lower())
                quotes.append(q)

        # Do not inflate authority pressure on a low-signal informational notice
        if key == "authority" and signals["status"] == "no_strong_scam_signals":
            rule_score = 0
            quotes = []
        else:
            rule_score = min(100, len(quotes) * per_hit)
            if rule_score > 0 and len(quotes) == 1:
                rule_score = max(rule_score, 45)

        score = rule_score
        source = "rule-based"

        if gemini_pressure and key in gemini_pressure:
            ai_dim = gemini_pressure[key]
            ai_score = max(0, min(100, int(ai_dim["score"])))
            ai_quote = ai_dim.get("evidence", "").strip()
            # Keep AI quote only if it actually exists in the message
            if ai_quote and ai_quote.lower() in lower_text and ai_quote not in quotes:
                quotes.append(ai_quote)
            if rule_score > 0:
                score = round((rule_score + ai_score) / 2)
                source = "rule-based + gemini"
            elif ai_score > 0 and quotes:
                score = ai_score
                source = "gemini"

        result_dims.append(
            {
                "id": key,
                "label": label,
                "score": score,
                "evidence": quotes,
                "evidence_note": (
                    "Quoted directly from the submitted message."
                    if quotes
                    else "No direct trigger quote detected for this tactic."
                ),
                "source": source,
            }
        )

    return {
        "prediction_label": "Predicted, not certain",
        "dimensions": result_dims,
    }


def build_family_rescue_card(signals: dict[str, Any], scam_type: str) -> dict[str, Any]:
    """Generate simple, shareable family warnings in English, Hindi, and Kannada."""
    is_low_signal = signals["status"] == "no_strong_scam_signals"

    if is_low_signal:
        cards = {
            "en": {
                "language": "English",
                "title": "Family Safety Check",
                "message": (
                    "No obvious scam link or OTP request found, but never assume 100% safety. "
                    "Open the official app directly to verify. Never share OTP, PIN, or CVV."
                ),
            },
            "hi": {
                "language": "हिन्दी (Hindi)",
                "title": "परिवार सुरक्षा जांच",
                "message": (
                    "स्पष्ट लिंक या OTP मांग नहीं दिखी, लेकिन 100% सुरक्षा की गारंटी नहीं है। "
                    "सीधे आधिकारिक ऐप में जांच करें। OTP, PIN या CVV कभी साझा न करें।"
                ),
            },
            "kn": {
                "language": "ಕನ್ನಡ (Kannada)",
                "title": "ಕುಟುಂಬ ಸುರಕ್ಷತಾ ಪರಿಶೀಲನೆ",
                "message": (
                    "ಸ್ಪಷ್ಟ ಲಿಂಕ್ ಅಥವಾ OTP ಬೇಡಿಕೆ ಕಂಡುಬಂದಿಲ್ಲ, ಆದರೆ 100% ಸುರಕ್ಷಿತ ಎಂದು ಭಾವಿಸಬೇಡಿ. "
                    "ನೇರವಾಗಿ ಅಧಿಕೃತ ಆ್ಯಪ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ. OTP, PIN ಅಥವಾ CVV ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."
                ),
            },
        }
    else:
        cards = {
            "en": {
                "language": "English",
                "title": f"Family Alert: Possible {scam_type}",
                "message": (
                    f"Pause — this looks like {scam_type}. Do NOT click links, pay fees, install apps, or share OTP/PIN. "
                    "Verify in the official app directly. Already acted? Call 1930 or visit cybercrime.gov.in now."
                ),
            },
            "hi": {
                "language": "हिन्दी (Hindi)",
                "title": f"परिवार सतर्कता: संभावित {scam_type}",
                "message": (
                    f"रुकें — यह संदेश संभावित {scam_type} जैसा है। लिंक न खोलें, पैसे न भेजें और OTP/PIN न बताएं। "
                    "सीधे आधिकारिक ऐप में जांच करें। गलती हो गई हो तो तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।"
                ),
            },
            "kn": {
                "language": "ಕನ್ನಡ (Kannada)",
                "title": f"ಕುಟುಂಬ ಎಚ್ಚರಿಕೆ: ಸಂಭಾವ್ಯ {scam_type}",
                "message": (
                    f"ನಿಲ್ಲಿರಿ — ಇದು {scam_type} ಲಕ್ಷಣ ತೋರಿಸುತ್ತಿದೆ. ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಹಣ ಕಳುಹಿಸಬೇಡಿ, OTP/PIN ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. "
                    "ಅಧಿಕೃತ ಆ್ಯಪ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ. ಈಗಾಗಲೇ ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ 1930 ಕ್ಕೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ."
                ),
            },
        }

    return {
        "source": "rule-based",
        "prediction_label": "Predicted, not certain",
        "languages": cards,
    }


def build_recovery_checklist(
    signals: dict[str, Any] | None = None,
    actions: list[str] | None = None,
) -> dict[str, Any]:
    """Build an emergency 'I already did it' recovery checklist tailored to what happened."""
    vectors = (signals or {}).get("vectors", {})
    chosen = set(actions or [])
    show_all = len(chosen) == 0

    steps: list[dict[str, str]] = []

    if show_all or "installed_app" in chosen or (not chosen and vectors.get("install_app")):
        steps.append(
            {
                "id": "disconnect_uninstall",
                "priority": "DO FIRST",
                "title": "Turn on Airplane Mode & delete the app",
                "detail": "Cut Wi-Fi/mobile data right away, then uninstall AnyDesk, TeamViewer, or chat APKs.",
            }
        )

    if show_all or chosen & {"paid", "shared_otp", "installed_app"}:
        steps.append(
            {
                "id": "call_1930",
                "priority": "URGENT",
                "title": "Call 1930 (India Cybercrime Helpline)",
                "detail": "Call right away if money moved or you shared OTP/card/UPI details so funds can be frozen.",
            }
        )
        steps.append(
            {
                "id": "freeze_bank",
                "priority": "URGENT",
                "title": "Block cards, UPI ID & netbanking",
                "detail": "Call the number on the back of your bank card or use your official bank app.",
            }
        )

    if show_all or chosen & {"clicked", "shared_otp", "installed_app"}:
        steps.append(
            {
                "id": "reset_passwords",
                "priority": "SECURE",
                "title": "Change passwords from another safe phone",
                "detail": "If you typed a password or installed an app, reset your bank & email passwords on a clean device.",
            }
        )

    steps.append(
        {
            "id": "report_portal",
            "priority": "REPORT",
            "title": "Report at cybercrime.gov.in (Helpline 1930)",
            "detail": "File an official complaint on https://cybercrime.gov.in and keep your acknowledgement number.",
        }
    )
    steps.append(
        {
            "id": "preserve_evidence",
            "priority": "PROOF",
            "title": "Save screenshots & transaction IDs (UTR)",
            "detail": "Keep screenshots of the message, caller number, and any payment receipt before blocking.",
        }
    )

    return {
        "title": "I Already Did It: Emergency Recovery",
        "helpline": "1930",
        "portal": "cybercrime.gov.in",
        "source": "rule-based",
        "selected_actions": sorted(chosen),
        "steps": steps,
    }
