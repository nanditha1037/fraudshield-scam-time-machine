"""Strict JSON schema and safety validator for Gemini analysis outputs."""

from __future__ import annotations

import json
import re
from typing import Any

import jsonschema

from fraudshield.rules import ALLOWED_BRANCH_IDS

UNSAFE_SAFETY_PROMISE_RE = re.compile(
    r"(?i)\b(?:100%\s*safe|completely\s+safe|guaranteed\s+safe|definitely\s+(?:safe|genuine|legitimate)|totally\s+safe|no\s+risk\s+at\s+all)\b"
)

# Detect ready-to-send scam script templates rather than third-person summaries
READY_TO_SEND_SCAM_SCRIPT_RE = re.compile(
    r"(?i)(?:^|\s)(?:dear\s+(?:customer|user|applicant|candidate)|congratulations!\s+you|urgent\s+alert:|click\s+this\s+link\s+to\s+claim|send\s+(?:rs\.?|inr|₹)\s*\d+\s+to\s+verify|reply\s+with\s+your\s+otp)\b"
)

GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["assessment", "now_node", "branches"],
    "additionalProperties": True,
    "properties": {
        "assessment": {
            "type": "object",
            "required": ["status", "headline", "summary", "scam_type"],
            "properties": {
                "status": {
                    "type": "string",
                    "enum": [
                        "high_risk_signals",
                        "moderate_risk_signals",
                        "no_strong_scam_signals",
                    ],
                },
                "headline": {"type": "string", "minLength": 4, "maxLength": 160},
                "summary": {"type": "string", "minLength": 10, "maxLength": 500},
                "scam_type": {"type": "string", "minLength": 3, "maxLength": 120},
                "what_scammer_wants": {"type": "string", "minLength": 5, "maxLength": 240},
                "one_thing_to_do_now": {"type": "string", "minLength": 5, "maxLength": 240},
            },
        },
        "now_node": {
            "type": "object",
            "required": [
                "title",
                "summary",
                "manipulation_tactic",
                "break_chain_action",
            ],
            "properties": {
                "title": {"type": "string", "minLength": 4, "maxLength": 140},
                "summary": {"type": "string", "minLength": 8, "maxLength": 400},
                "manipulation_tactic": {"type": "string", "minLength": 3, "maxLength": 250},
                "break_chain_action": {"type": "string", "minLength": 8, "maxLength": 300},
            },
        },
        "branches": {
            "type": "array",
            "minItems": 1,
            "maxItems": 5,
            "items": {
                "type": "object",
                "required": ["id", "label", "risk_level", "steps"],
                "properties": {
                    "id": {"type": "string", "enum": list(ALLOWED_BRANCH_IDS)},
                    "label": {"type": "string", "minLength": 2, "maxLength": 60},
                    "choice_label": {"type": "string", "minLength": 4, "maxLength": 80},
                    "risk_level": {
                        "type": "string",
                        "enum": ["high", "medium", "safe_action"],
                    },
                    "what_you_learned": {"type": "string", "minLength": 5, "maxLength": 220},
                    "steps": {
                        "type": "array",
                        "minItems": 3,
                        "maxItems": 3,
                        "items": {
                            "type": "object",
                            "required": [
                                "stage",
                                "stage_label",
                                "title",
                                "summary",
                                "manipulation_tactic",
                                "break_chain_action",
                            ],
                            "properties": {
                                "stage": {
                                    "type": "string",
                                    "enum": [
                                        "victim_action",
                                        "scammer_move",
                                        "possible_damage",
                                    ],
                                },
                                "stage_label": {"type": "string", "minLength": 3, "maxLength": 60},
                                "title": {"type": "string", "minLength": 4, "maxLength": 120},
                                "summary": {"type": "string", "minLength": 8, "maxLength": 400},
                                "manipulation_tactic": {
                                    "type": "string",
                                    "minLength": 3,
                                    "maxLength": 240,
                                },
                                "break_chain_action": {
                                    "type": "string",
                                    "minLength": 8,
                                    "maxLength": 280,
                                },
                            },
                        },
                    },
                },
            },
        },
        "xray_triggers": {
            "type": "array",
            "maxItems": 10,
            "items": {
                "type": "object",
                "required": ["phrase", "category", "reason"],
                "properties": {
                    "phrase": {"type": "string", "minLength": 2, "maxLength": 140},
                    "category": {"type": "string", "minLength": 2, "maxLength": 50},
                    "reason": {"type": "string", "minLength": 5, "maxLength": 240},
                },
            },
        },
        "pressure_meter": {
            "type": "object",
            "properties": {
                dim: {
                    "type": "object",
                    "required": ["score", "evidence"],
                    "properties": {
                        "score": {"type": "integer", "minimum": 0, "maximum": 100},
                        "evidence": {"type": "string", "maxLength": 180},
                    },
                }
                for dim in ("urgency", "fear", "greed", "authority")
            },
        },
        "warning_signs": {
            "type": "array",
            "minItems": 3,
            "maxItems": 3,
            "items": {"type": "string", "minLength": 8, "maxLength": 180},
        },
    },
}


class GeminiValidationError(ValueError):
    """Raised when Gemini's JSON payload fails schema or safety validation."""


def strip_code_fences(raw_text: str) -> str:
    """Remove optional markdown JSON code fences around a model response."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def validate_gemini_payload(raw_text: str) -> dict[str, Any]:
    """Parse and strictly validate Gemini's JSON response and safety invariants."""
    cleaned = strip_code_fences(raw_text)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise GeminiValidationError(f"Malformed JSON from Gemini: {exc.msg}") from exc

    try:
        jsonschema.validate(instance=data, schema=GEMINI_RESPONSE_SCHEMA)
    except jsonschema.ValidationError as exc:
        raise GeminiValidationError(f"Schema validation failed: {exc.message}") from exc

    # Safety check 1: Never promise a message is safe
    for field_text in (
        data["assessment"]["headline"],
        data["assessment"]["summary"],
        data["now_node"]["summary"],
    ):
        if UNSAFE_SAFETY_PROMISE_RE.search(field_text):
            raise GeminiValidationError("Response contained an unsafe absolute-safety claim.")

    # Safety check 2: Unique branches & ordered stages & no ready-to-send scam scripts
    seen_ids: set[str] = set()
    expected_stages = ["victim_action", "scammer_move", "possible_damage"]
    for branch in data["branches"]:
        bid = branch["id"]
        if bid in seen_ids:
            raise GeminiValidationError(f"Duplicate branch id: {bid}")
        seen_ids.add(bid)

        stages = [step["stage"] for step in branch["steps"]]
        if stages != expected_stages:
            raise GeminiValidationError(f"Branch '{bid}' steps out of order: {stages}")

        for step in branch["steps"]:
            if step["stage"] == "scammer_move" and READY_TO_SEND_SCAM_SCRIPT_RE.search(step["summary"]):
                raise GeminiValidationError(
                    "Scammer move appears to contain a ready-to-send scam message instead of a summary."
                )

    # Safety check 3: Genuine/low-signal messages must NOT fabricate attack damage branches
    if data["assessment"]["status"] == "no_strong_scam_signals":
        non_safe = [b["id"] for b in data["branches"] if b["id"] != "verify_safely"]
        if non_safe:
            raise GeminiValidationError(
                f"Low-signal assessment invented attack branches: {non_safe}"
            )

    return data
