"""End-to-end tests for the core Scam Time Machine timeline and safety guarantees."""

from __future__ import annotations

import json
import pytest

from fraudshield.analyzer import analyze_message
from fraudshield.config import Settings
from fraudshield.samples import SAMPLE_MESSAGES
from fraudshield.validator import GeminiValidationError, validate_gemini_payload


def _get_sample(sample_id: str) -> str:
    for item in SAMPLE_MESSAGES:
        if item["id"] == sample_id:
            return item["text"]
    raise AssertionError(f"Missing sample {sample_id}")


def _dummy_settings(api_key: str = "") -> Settings:
    return Settings(
        gemini_api_key=api_key,
        gemini_model="gemini-2.5-flash",
        gemini_timeout_seconds=5,
        max_message_chars=2500,
    )


def test_kyc_scam_timeline_branches_and_defanging():
    res = analyze_message(_get_sample("kyc_scam"), settings=_dummy_settings())
    assert res["prediction_disclaimer"] == "Predicted, not certain"
    assert res["message_stats"]["links_opened"] is False
    assert res["analysis_meta"]["message_stored"] is False
    assert res["message_stats"]["urls_detected"] == ["hxxp://sbi-kyc-update[.]invalid/verify"]
    assert res["assessment"]["status"] == "high_risk_signals"

    branch_ids = [b["id"] for b in res["timeline"]["branches"]]
    assert "click_link" in branch_ids
    assert "share_otp" in branch_ids
    assert "verify_safely" in branch_ids
    assert "install_app" not in branch_ids

    for branch in res["timeline"]["branches"]:
        assert branch["prediction_label"] == "Predicted, not certain"
        assert len(branch["steps"]) == 3
        for step in branch["steps"]:
            assert step["manipulation_tactic"]
            assert "Break the chain here" in step["break_chain_action"]
            assert step["source"]


def test_fake_internship_scam_selects_pay_and_link():
    res = analyze_message(_get_sample("fake_internship"), settings=_dummy_settings())
    assert res["assessment"]["status"] == "high_risk_signals"
    branch_ids = [b["id"] for b in res["timeline"]["branches"]]
    assert "click_link" in branch_ids
    assert "pay" in branch_ids
    assert "verify_safely" in branch_ids
    assert "install_app" not in branch_ids


def test_apk_scam_selects_install_app():
    msg = (
        "Your parcel is stuck. Download AnyDesk remote support app or install "
        "tracking-update.apk to confirm delivery immediately."
    )
    res = analyze_message(msg, settings=_dummy_settings())
    branch_ids = [b["id"] for b in res["timeline"]["branches"]]
    assert "install_app" in branch_ids
    assert "verify_safely" in branch_ids


def test_genuine_message_does_not_invent_scam_timeline():
    res = analyze_message(_get_sample("genuine_message"), settings=_dummy_settings())
    assert res["assessment"]["status"] == "no_strong_scam_signals"
    assert res["timeline"]["mode"] == "no_scam_timeline"
    assert "never promises" in res["safety_promise_disclaimer"].lower()
    branch_ids = [b["id"] for b in res["timeline"]["branches"]]
    assert branch_ids == ["verify_safely"]


def test_gemini_valid_json_produces_hybrid_timeline():
    valid_ai_payload = {
        "assessment": {
            "status": "high_risk_signals",
            "headline": "High-risk KYC phishing detected",
            "summary": "Likely credential and OTP phishing attempt; predicted, not certain.",
            "scam_type": "KYC Suspension Phishing",
        },
        "now_node": {
            "title": "Now: Urgent KYC Warning Received",
            "summary": "Message threatens immediate account suspension unless you click an external link.",
            "manipulation_tactic": "Fear of account lock + artificial deadline",
            "break_chain_action": "Break the chain here: Do not tap the link; open your official bank app.",
        },
        "branches": [
            {
                "id": "click_link",
                "label": "Click the Link",
                "risk_level": "high",
                "steps": [
                    {
                        "stage": "victim_action",
                        "stage_label": "Victim's Action",
                        "title": "You open the lookalike link",
                        "summary": "You visit an unverified site mimicking your bank portal.",
                        "manipulation_tactic": "Brand impersonation",
                        "break_chain_action": "Break the chain here: Close the tab without entering data.",
                    },
                    {
                        "stage": "scammer_move",
                        "stage_label": "Scammer's Likely Next Move",
                        "title": "Harvests login and requests OTP",
                        "summary": "The attacker captures your credentials and triggers a live bank login to prompt an OTP.",
                        "manipulation_tactic": "Two-step compliance trap",
                        "break_chain_action": "Break the chain here: Never enter banking passwords outside the official app.",
                    },
                    {
                        "stage": "possible_damage",
                        "stage_label": "Possible Damage",
                        "title": "Unauthorized account debit",
                        "summary": "Funds can be transferred rapidly once login and OTP are captured.",
                        "manipulation_tactic": "Speed before victim notices alerts",
                        "break_chain_action": "Break the chain here: Freeze account and call 1930.",
                    },
                ],
            }
        ],
    }

    def fake_gemini(_msg, _signals, _settings):
        return json.dumps(valid_ai_payload), "ok", "ok"

    res = analyze_message(
        _get_sample("kyc_scam"),
        settings=_dummy_settings("fake-key"),
        gemini_caller=fake_gemini,
    )
    assert res["analysis_meta"]["gemini_used"] is True
    assert res["timeline"]["mode"] == "hybrid"
    assert "gemini" in res["assessment"]["sources"]
    branch_ids = [b["id"] for b in res["timeline"]["branches"]]
    assert "click_link" in branch_ids
    assert "verify_safely" in branch_ids


def test_gemini_malformed_json_triggers_generic_fallback():
    def bad_gemini(_msg, _signals, _settings):
        return "{not valid json", "ok", "ok"

    res = analyze_message(
        _get_sample("kyc_scam"),
        settings=_dummy_settings("fake-key"),
        gemini_caller=bad_gemini,
    )
    assert res["analysis_meta"]["gemini_used"] is False
    assert res["analysis_meta"]["gemini_status"] == "validation_failed"
    assert res["timeline"]["mode"] == "generic_fallback"
    assert "Generic" in res["timeline"]["mode_label"]


def test_validator_rejects_ready_to_send_scam_script():
    bad_payload = {
        "assessment": {
            "status": "high_risk_signals",
            "headline": "KYC scam warning",
            "summary": "Likely phishing message.",
            "scam_type": "KYC Scam",
        },
        "now_node": {
            "title": "Now: Message Received",
            "summary": "Urgent alert received.",
            "manipulation_tactic": "Fear",
            "break_chain_action": "Break the chain here: Ignore link.",
        },
        "branches": [
            {
                "id": "click_link",
                "label": "Click the Link",
                "risk_level": "high",
                "steps": [
                    {
                        "stage": "victim_action",
                        "stage_label": "Victim's Action",
                        "title": "Open link",
                        "summary": "Victim opens link.",
                        "manipulation_tactic": "Urgency",
                        "break_chain_action": "Break the chain here: Close tab.",
                    },
                    {
                        "stage": "scammer_move",
                        "stage_label": "Scammer's Likely Next Move",
                        "title": "Sends lure",
                        "summary": "Dear customer, click this link to claim refund immediately.",
                        "manipulation_tactic": "Urgency",
                        "break_chain_action": "Break the chain here: Do not click.",
                    },
                    {
                        "stage": "possible_damage",
                        "stage_label": "Possible Damage",
                        "title": "Loss",
                        "summary": "Money lost.",
                        "manipulation_tactic": "Deception",
                        "break_chain_action": "Break the chain here: Call 1930.",
                    },
                ],
            }
        ],
    }
    with pytest.raises(GeminiValidationError):
        validate_gemini_payload(json.dumps(bad_payload))


def test_validator_rejects_absolute_safety_promise_and_invented_genuine_branches():
    unsafe_payload = {
        "assessment": {
            "status": "no_strong_scam_signals",
            "headline": "This message is 100% safe",
            "summary": "Guaranteed safe bank message.",
            "scam_type": "Genuine",
        },
        "now_node": {
            "title": "Now: Notice",
            "summary": "Statement alert.",
            "manipulation_tactic": "None",
            "break_chain_action": "Break the chain here: Verify in app.",
        },
        "branches": [
            {
                "id": "click_link",
                "label": "Click Link",
                "risk_level": "high",
                "steps": [
                    {
                        "stage": "victim_action",
                        "stage_label": "Victim's Action",
                        "title": "Opens link",
                        "summary": "Victim opens page.",
                        "manipulation_tactic": "None",
                        "break_chain_action": "Break the chain here: Close.",
                    },
                    {
                        "stage": "scammer_move",
                        "stage_label": "Scammer's Likely Next Move",
                        "title": "Steals info",
                        "summary": "Attacker steals info.",
                        "manipulation_tactic": "Deception",
                        "break_chain_action": "Break the chain here: Stop.",
                    },
                    {
                        "stage": "possible_damage",
                        "stage_label": "Possible Damage",
                        "title": "Loss",
                        "summary": "Money lost.",
                        "manipulation_tactic": "Speed",
                        "break_chain_action": "Break the chain here: Call 1930.",
                    },
                ],
            }
        ],
    }
    with pytest.raises(GeminiValidationError):
        validate_gemini_payload(json.dumps(unsafe_payload))


def test_empty_and_oversized_messages_raise_value_error():
    with pytest.raises(ValueError):
        analyze_message("   ", settings=_dummy_settings())
    with pytest.raises(ValueError):
        analyze_message("x" * 2600, settings=_dummy_settings())


def test_gemini_client_logs_error_without_exposing_key_and_retries_404(monkeypatch, caplog):
    import requests
    from fraudshield.gemini_client import call_gemini
    from fraudshield.rules import detect_signals

    secret_key = "SUPER_SECRET_TEST_KEY_999"
    called_urls = []

    class FakeResponse:
        def __init__(self, status_code, body):
            self.status_code = status_code
            self._body = body
            self.reason = "Error"

        def json(self):
            return self._body

    def fake_post(url, headers=None, json=None, timeout=None):
        called_urls.append((url, headers))
        if "gemini-2.5-flash" in url:
            return FakeResponse(404, {"error": {"message": "Model gemini-2.5-flash is not found"}})
        return FakeResponse(403, {"error": {"message": "API key invalid"}})

    monkeypatch.setattr(requests, "post", fake_post)
    signals = detect_signals(_get_sample("fake_internship"))

    with caplog.at_level("WARNING", logger="fraudshield.gemini"):
        raw, status, note = call_gemini(
            _get_sample("fake_internship"),
            signals,
            Settings(secret_key, "gemini-2.5-flash", 5, 2500),
        )

    assert raw is None
    assert status == "api_error"
    assert "temporarily unavailable" in note.lower()
    assert len(called_urls) == 2
    assert "gemini-2.5-flash" in called_urls[0][0]
    assert "gemini-3.5-flash-lite" in called_urls[1][0]
    assert called_urls[0][1]["x-goog-api-key"] == secret_key
    assert secret_key not in caplog.text
    assert secret_key not in note


def test_gemini_read_timeout_retries_once_and_returns_friendly_note(monkeypatch):
    import requests
    from fraudshield.gemini_client import call_gemini
    from fraudshield.rules import detect_signals

    attempts = {"count": 0}

    def fake_post(url, headers=None, json=None, timeout=None):
        attempts["count"] += 1
        assert timeout == 25
        raise requests.ReadTimeout("timed out")

    monkeypatch.setattr(requests, "post", fake_post)
    signals = detect_signals(_get_sample("kyc_scam"))
    raw, status, note = call_gemini(
        _get_sample("kyc_scam"),
        signals,
        Settings("test-key", "gemini-3.5-flash-lite", 25, 2500),
    )
    assert attempts["count"] == 2
    assert raw is None
    assert status == "api_error"
    assert "too long" in note.lower()
    assert "readtimeout" not in note.lower()
