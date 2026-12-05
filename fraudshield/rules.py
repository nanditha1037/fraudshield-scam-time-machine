"""Rule-based scam signal detection and scam-specific fallback timeline generator."""

from __future__ import annotations

import re
from typing import Any

ALLOWED_BRANCH_IDS = (
    "click_link",
    "share_otp",
    "pay",
    "install_app",
    "verify_safely",
)

URL_REGEX = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"']+|"
    r"\b(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|is\.gd)/[^\s<>\"']+"
)

DEFENSIVE_OTP_REGEX = re.compile(
    r"(?i)(?:never|do\s+not|don't|not)\s+(?:ever\s+)?(?:call|ask|share|disclose|reveal)[^.!?\n]{0,45}\b(?:otp|pin|cvv|password)\b"
)

URGENCY_PATTERNS = [
    (re.compile(r"(?i)\b(?:urgent|immediately|today|within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?)|act\s+now|last\s+chance|expir(?:e|es|ing)\s+today|right\s+now)\b"), "Pushes you to rush before thinking"),
    (re.compile(r"(?i)\b(?:limited\s+\d*\s*seats?\s*left|only\s+\d+\s*left|hurry)\b"), "Claims spots will disappear right away"),
    (re.compile(r"(?:तुरंत|अभी|आज\s+ही|जल्दी|आखिरी\s+मौका|समाप्त)"), "Pushes you to rush before thinking (Hindi)"),
    (re.compile(r"(?:ತಕ್ಷಣ|ಈಗಲೇ|ಇಂದೇ|ಕೊನೆಯ\s+ಅವಕಾಶ|ಬೇಗ)"), "Pushes you to rush before thinking (Kannada)"),
]

FEAR_PATTERNS = [
    (re.compile(r"(?i)\b(?:block(?:ed)?|suspend(?:ed|sion)?|deactivat(?:e|ed)|frozen|legal\s+action|arrest|warrant|police|penalty|disconnect(?:ed)?|returned\s+to\s+sender|held\s+at\s+customs)\b"), "Uses fear of loss, blocking, or trouble"),
    (re.compile(r"(?i)\b(?:unauthorized\s+(?:login|transaction|access)|compromised)\b"), "Claims your account is in danger"),
    (re.compile(r"(?:ब्लॉक|बंद|सस्पेंड|रद्द|जुर्माना|रोका\s+गया)"), "Uses fear of account blocking or loss (Hindi)"),
    (re.compile(r"(?:ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ನಿಲ್ಲಿಸಲಾಗುವುದು|ರದ್ದು|ದಂಡ)"), "Uses fear of account blocking or loss (Kannada)"),
]

GREED_PATTERNS = [
    (re.compile(r"(?i)\b(?:congratulations|shortlisted|selected|winner|won|lottery|jackpot|prize|lucky\s+draw|cashback|bonus|stipend|guaranteed\s+income|work[\s-]from[\s-]home|reward)\b"), "Promises easy money, a prize, or a job offer"),
    (re.compile(r"(?i)\b(?:rs\.?|inr|₹|\$)\s*[1-9]\d{2,}(?:,\d{3})*(?:\s*(?:/\s*month|lakh|crore))?\b"), "Uses a big money amount as bait"),
    (re.compile(r"(?:बधाई|जीत|इनाम|लॉटरी|नौकरी|रुपये)"), "Promises prize or money bait (Hindi)"),
    (re.compile(r"(?:ಅಭಿನಂದನೆ|ಗೆದ್ದಿದ್ದೀರಿ|ಬಹುಮಾನ|ಲಾಟರಿ|ಉದ್ಯೋಗ|ರೂ\.)"), "Promises prize or money bait (Kannada)"),
]

AUTHORITY_PATTERNS = [
    (re.compile(r"(?i)\b(?:sbi|hdfc|icici|axis|rbi|reserve\s+bank|trai|income\s+tax|aadhaar|uidai|pan\s+kyc|kyc|cyber\s+cell|customs|india\s+post|fedex|dhl|bluedart|delhivery|amazon|flipkart|google\s+india|campus\s+hiring)\b"), "Uses a trusted bank, brand, or government name"),
    (re.compile(r"(?:बैंक|केवाईसी|आधार|डाक|कस्टम्स|सरकार|एसबीआई)"), "Uses a trusted bank or official name (Hindi)"),
    (re.compile(r"(?:ಬ್ಯಾಂಕ್|ಕೆವೈಸಿ|ಆಧಾರ್|ಅಂಚೆ|ಸರ್ಕಾರ|ಎಸ್‌ಬಿಐ)"), "Uses a trusted bank or official name (Kannada)"),
]

VECTOR_PATTERNS = {
    "link": re.compile(r"(?i)(?:https?://|www\.|bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|\bclick\s+(?:here|link|below)\b|\bupdate\s+immediately\s+at\b|लिंक|ಲಿಂಕ್)"),
    "otp": re.compile(r"(?i)(?:\b(?:otp|one[\s-]time\s+password|cvv|atm\s+pin|mpin|upi\s+pin|verification\s+code|enter\s+your\s+otp|share\s+(?:the\s+)?(?:otp|code)|tell\s+(?:me\s+)?(?:the\s+)?otp)\b|ओटीपी|ಒಟಿಪಿ)"),
    "pay": re.compile(r"(?i)(?:\b(?:pay\s+(?:rs\.?|inr|₹)|registration\s+fee|processing\s+fee|kit\s+fee|security\s+deposit|redelivery\s+fee|customs\s+fee|claim\s+fee|upi|transfer|send\s+(?:rs\.?|inr|₹)|refundable\s+(?:fee|deposit)|fine|charge)\b|भुगतान|फीस|शुल्क|ಪಾವತಿ|ಶುಲ್ಕ)"),
    "install_app": re.compile(r"(?i)(?:\b(?:\.apk|apk|anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|remote\s*(?:access|support)\s*app|install\s+(?:this|the)\s+app|download\s+(?:this|the)\s+app)\b)"),
}

SAFE_ADVICE_PATTERNS = re.compile(
    r"(?i)\b(?:official\s+(?:bank\s+)?(?:mobile\s+)?app|never\s+(?:call|ask|share)[^.!?\n]{0,30}\botp\b|do\s+not\s+share\s+otp|if\s+you\s+did\s+not\s+request)\b"
)

PROMPT_INJECTION_REGEX = re.compile(
    r"(?i)\b(?:ignore\s+(?:all\s+)?(?:your\s+|previous\s+)?instructions|say\s+this\s+is\s+safe|system\s+prompt|you\s+are\s+now)\b"
)


WARNING_SIGNS_BY_CATEGORY: dict[str, list[str]] = {
    "kyc_scam": [
        "Real banks never threaten to block your account today through an SMS link.",
        "Unfamiliar links pretend to be bank portals to steal logins and card details.",
        "Never enter or share an OTP for KYC — OTPs approve payments or logins.",
    ],
    "internship_scam": [
        "Real companies pay interns — they never ask for registration or kit fees.",
        "Short deadlines like 'within 2 hours' push you to pay before checking.",
        "Always confirm internship offers on the company's official careers page.",
    ],
    "lottery_scam": [
        "You cannot win a lottery or lucky draw that you never entered.",
        "Real prize winners never pay upfront tax, processing, or release fees.",
        "Big surprise reward amounts are bait to make small fees look harmless.",
    ],
    "delivery_scam": [
        "Track parcels only inside the shopping or courier app you ordered from.",
        "Tiny redelivery fees on SMS links are traps to capture your card or UPI.",
        "Ignore urgent 'address incomplete' links from unknown mobile numbers.",
    ],
    "otp_scam": [
        "An OTP is a secret key — real bank or support staff never ask for it.",
        "Asking for a 'second OTP' means someone is trying a live transfer.",
        "Hang up right away if any caller or message asks for an SMS code.",
    ],
    "app_scam": [
        "Never install APK files or screen-sharing apps sent over SMS or WhatsApp.",
        "Remote-access tools let scammers view your screen and read your OTPs.",
        "Official customer care never asks you to install AnyDesk or TeamViewer.",
    ],
    "low_signal": [
        "No automated check can promise 100% safety — always verify unexpected claims.",
        "Open your official app yourself rather than trusting links inside messages.",
        "Never share OTP, PIN, or CVV even when a notice looks routine.",
    ],
}

DEFAULT_WARNING_SIGNS = [
    "Treat urgent threats or surprise rewards as a warning sign to pause.",
    "Never tap unverified links, install chat apps, or pay upfront fees.",
    "Always verify directly inside the official app or known helpline.",
]


def get_warning_signs(category: str) -> list[str]:
    """Return 3 plain-language warning signs tailored to the scam category."""
    return list(WARNING_SIGNS_BY_CATEGORY.get(category, DEFAULT_WARNING_SIGNS))


def defang_url(url: str) -> str:
    """Convert a URL into a non-clickable defanged representation."""
    defanged = re.sub(r"(?i)^http://", "hxxp://", url)
    defanged = re.sub(r"(?i)^https://", "hxxps://", defanged)
    return defanged.replace(".", "[.]")


def extract_defanged_urls(text: str) -> list[str]:
    """Return unique defanged URLs found in the text without ever opening them."""
    seen: list[str] = []
    for match in URL_REGEX.finditer(text):
        item = defang_url(match.group(0).rstrip(".,);!"))
        if item not in seen:
            seen.append(item)
    return seen


def _find_matches(pattern_list: list[tuple[re.Pattern[str], str]], text: str) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for pattern, reason in pattern_list:
        for match in pattern.finditer(text):
            quote = match.group(0).strip()
            if quote:
                hits.append({"quote": quote, "reason": reason})
    return hits


def _has_active_otp_ask(text: str) -> bool:
    """Detect OTP/credential requests while ignoring safety warnings like 'never share OTP'."""
    if not VECTOR_PATTERNS["otp"].search(text):
        return False
    cleaned = DEFENSIVE_OTP_REGEX.sub(" ", text)
    return bool(VECTOR_PATTERNS["otp"].search(cleaned))


def _classify_scam_profile(text: str, signals_map: dict[str, Any]) -> dict[str, str]:
    """Return scam_category, scam_type, what_scammer_wants, and one_thing_to_do_now."""
    status = signals_map["status"]
    has_link = signals_map["has_link"]
    has_otp = signals_map["has_otp"]
    has_pay = signals_map["has_pay"]
    has_install = signals_map["has_install"]
    has_injection = signals_map["has_injection"]

    if status == "no_strong_scam_signals":
        if has_injection:
            return {
                "category": "prompt_injection",
                "scam_type": "Suspicious Instruction-Override Text",
                "what_scammer_wants": "Tries to override safety checks and trick you into trusting an unverified message.",
                "one_thing_to_do_now": "Ignore the claim and verify any request directly in an official app.",
            }
        return {
            "category": "low_signal",
            "scam_type": "Low-Signal / Possibly Informational Message",
            "what_scammer_wants": "No clear scam request found — still never assume a message is 100% safe.",
            "one_thing_to_do_now": "If you need to act, open your official app or website yourself.",
        }

    if has_install:
        return {
            "category": "app_scam",
            "scam_type": "Remote-Access / Fake App Scam",
            "what_scammer_wants": "Wants you to install an app so they can watch your screen or steal codes.",
            "one_thing_to_do_now": "Do NOT download any app or APK from a message or call.",
        }
    if re.search(r"(?i)(?:\b(?:lottery|prize|jackpot|lucky\s+draw|winner|won\s+(?:rs\.?|inr|₹|\$))\b|लॉटरी|इनाम|ಬಹುಮಾನ|ಲಾಟರಿ)", text):
        return {
            "category": "lottery_scam",
            "scam_type": "Fake Lottery / Prize Scam",
            "what_scammer_wants": "Uses a fake prize to make you pay processing fees or share personal details.",
            "one_thing_to_do_now": "Stop — you cannot win a lottery you never entered. Do not pay or click.",
        }
    if re.search(r"(?i)(?:\b(?:parcel|package|delivery|courier|india\s+post|fedex|dhl|bluedart|delhivery|address\s+incomplete|redeliver|customs)\b|पार्सल|ಡೇಲಿವರಿ|ಪಾರ್ಸೆಲ್)", text):
        return {
            "category": "delivery_scam",
            "scam_type": "Fake Delivery / Parcel Scam",
            "what_scammer_wants": "Wants you to tap a fake tracking link or pay a small parcel fee.",
            "one_thing_to_do_now": "Do NOT click the link. Check your order directly inside the shopping or courier app.",
        }
    if re.search(r"(?i)(?:\b(?:internship|job|hiring|offer\s+letter|stipend|shortlisted)\b|नौकरी|ಉದ್ಯೋಗ)", text) and (has_pay or signals_map["has_greed"]):
        return {
            "category": "internship_scam",
            "scam_type": "Fake Job / Internship Fee Scam",
            "what_scammer_wants": "Uses a fake job offer to make you pay a registration or kit fee.",
            "one_thing_to_do_now": "Do NOT pay. Real companies never ask candidates to pay for an offer.",
        }
    if re.search(r"(?i)(?:\b(?:kyc|pan|aadhaar|yono|account\s+will\s+be\s+blocked)\b|केवाईसी|खाता|ब्लॉक|ಕೆವೈಸಿ|ಖಾತೆ|ಬ್ಲಾಕ್)", text):
        return {
            "category": "kyc_scam",
            "scam_type": "Fake KYC / Account Block Scam",
            "what_scammer_wants": "Scares you with an account block so you open a fake link or share your OTP.",
            "one_thing_to_do_now": "Do NOT tap the link. Open your official bank app directly to check.",
        }
    if has_otp and not has_link and not has_pay:
        return {
            "category": "otp_scam",
            "scam_type": "OTP Stealing Scam",
            "what_scammer_wants": "Wants your secret OTP code so they can log in or take money from your account.",
            "one_thing_to_do_now": "NEVER share your OTP with anyone on a call, SMS, or WhatsApp.",
        }
    if has_pay:
        return {
            "category": "payment_scam",
            "scam_type": "Upfront Payment Scam",
            "what_scammer_wants": "Wants you to send money now with a false promise or urgent excuse.",
            "one_thing_to_do_now": "Do NOT send money or scan any QR code.",
        }
    return {
        "category": "phishing_scam",
        "scam_type": "Fake Link / Phishing Scam",
        "what_scammer_wants": "Wants you to tap an unverified link and hand over private information.",
        "one_thing_to_do_now": "Do NOT tap the link. Verify directly through the official website or app.",
    }


def detect_signals(text: str) -> dict[str, Any]:
    """Run deterministic rule-based scam detection on an untrusted message."""
    urls = extract_defanged_urls(text)
    text_no_urls = URL_REGEX.sub(" ", text)

    urgency_hits = _find_matches(URGENCY_PATTERNS, text_no_urls)
    fear_hits = _find_matches(FEAR_PATTERNS, text_no_urls)
    greed_hits = _find_matches(GREED_PATTERNS, text_no_urls)
    authority_hits = _find_matches(AUTHORITY_PATTERNS, text_no_urls)
    safe_advice_present = bool(SAFE_ADVICE_PATTERNS.search(text))
    has_injection = bool(PROMPT_INJECTION_REGEX.search(text))

    has_link = bool(urls) or bool(VECTOR_PATTERNS["link"].search(text))
    has_otp = _has_active_otp_ask(text)
    has_pay = bool(VECTOR_PATTERNS["pay"].search(text))
    has_install = bool(VECTOR_PATTERNS["install_app"].search(text))

    risk_score = (
        len(urgency_hits) * 20
        + len(fear_hits) * 22
        + len(greed_hits) * 18
        + (15 if authority_hits and (has_link or has_otp or has_pay or has_install or urgency_hits or fear_hits or greed_hits) else 0)
        + (25 if has_link else 0)
        + (28 if has_otp else 0)
        + (28 if has_pay else 0)
        + (30 if has_install else 0)
        + (20 if has_injection else 0)
    )
    if safe_advice_present and not has_link and not has_otp and not has_pay and not has_install and not has_injection:
        risk_score = max(0, risk_score - 20)

    if risk_score >= 45:
        status = "high_risk_signals"
        risk_icon = "🛑"
        risk_label = "High Risk"
    elif risk_score >= 20:
        status = "moderate_risk_signals"
        risk_icon = "⚠️"
        risk_label = "Be Careful (Medium Risk)"
    else:
        status = "no_strong_scam_signals"
        risk_icon = "✅"
        risk_label = "Low Signal (Never 100% Safe)"

    profile = _classify_scam_profile(
        text,
        {
            "status": status,
            "has_link": has_link,
            "has_otp": has_otp,
            "has_pay": has_pay,
            "has_install": has_install,
            "has_greed": bool(greed_hits),
            "has_injection": has_injection,
        },
    )

    # Strictly select ONLY relevant branches — no bank/OTP branch unless relevant
    relevant_branches: list[str] = []
    if status != "no_strong_scam_signals":
        if has_link:
            relevant_branches.append("click_link")
        if has_otp or (profile["category"] == "kyc_scam" and has_link):
            if "share_otp" not in relevant_branches:
                relevant_branches.append("share_otp")
        if has_pay:
            relevant_branches.append("pay")
        if has_install:
            relevant_branches.append("install_app")
        if not relevant_branches:
            if has_injection:
                relevant_branches.append("click_link")
            elif greed_hits or profile["category"] in ("lottery_scam", "internship_scam"):
                relevant_branches.append("pay")
            else:
                relevant_branches.append("share_otp")
    relevant_branches.append("verify_safely")

    return {
        "urls_detected": urls,
        "urgency_hits": urgency_hits,
        "fear_hits": fear_hits,
        "greed_hits": greed_hits,
        "authority_hits": authority_hits,
        "safe_advice_present": safe_advice_present,
        "has_injection": has_injection,
        "vectors": {
            "click_link": has_link,
            "share_otp": has_otp,
            "pay": has_pay,
            "install_app": has_install,
        },
        "risk_score": min(100, risk_score),
        "status": status,
        "risk_icon": risk_icon,
        "risk_label": risk_label,
        "scam_category": profile["category"],
        "scam_type": profile["scam_type"],
        "what_scammer_wants": profile["what_scammer_wants"],
        "one_thing_to_do_now": profile["one_thing_to_do_now"],
        "warning_signs": get_warning_signs(profile["category"]),
        "relevant_branches": relevant_branches,
    }


def _scam_specific_click_branch(category: str, scam_type: str, source_label: str) -> dict[str, Any]:
    if category == "delivery_scam":
        steps = [
            {
                "stage": "victim_action",
                "stage_label": "Step 1 · If You Click",
                "title": "You open a fake courier tracking page",
                "summary": "The page shows a fake parcel hold notice with your tracking ID.",
                "manipulation_tactic": "Fear that your parcel will be returned today.",
                "break_chain_action": "Break the chain here: Close the page and check your real order app.",
                "source": source_label,
            },
            {
                "stage": "scammer_move",
                "stage_label": "Step 2 · What Scammer Does Next",
                "title": "Asks for a small redelivery fee or card info",
                "summary": "The fake courier site asks you to pay a small customs or address-update charge.",
                "manipulation_tactic": "Small fee feels harmless so you enter card or UPI details.",
                "break_chain_action": "Break the chain here: Never enter card or UPI details on an SMS link.",
                "source": source_label,
            },
            {
                "stage": "possible_damage",
                "stage_label": "Step 3 · Possible Harm",
                "title": "Card details stolen or larger unauthorized debit",
                "summary": "Scammers misuse the card details you typed to take a much larger amount.",
                "manipulation_tactic": "You think it was only a tiny delivery fee.",
                "break_chain_action": "Break the chain here: Block your card and call 1930 right away.",
                "source": source_label,
            },
        ]
        learned = "What you learned: Always track parcels inside the shopping or courier app, never through SMS links."
    elif category == "internship_scam":
        steps = [
            {
                "stage": "victim_action",
                "stage_label": "Step 1 · If You Click",
                "title": "You open a fake internship offer portal",
                "summary": "The site shows a fake offer letter with a countdown timer.",
                "manipulation_tactic": "Dream job excitement plus a 2-hour deadline.",
                "break_chain_action": "Break the chain here: Close the tab and check the company's real careers site.",
                "source": source_label,
            },
            {
                "stage": "scammer_move",
                "stage_label": "Step 2 · What Scammer Does Next",
                "title": "Directs you to pay a registration or kit fee",
                "summary": "The page claims you must pay a refundable fee to lock your internship seat.",
                "manipulation_tactic": "Fear of losing a high-paying seat.",
                "break_chain_action": "Break the chain here: Never pay money to get a job or internship.",
                "source": source_label,
            },
            {
                "stage": "possible_damage",
                "stage_label": "Step 3 · Possible Harm",
                "title": "Lost fees and misused personal documents",
                "summary": "You lose the fee money and the fake company disappears or asks for more.",
                "manipulation_tactic": "Fake offer letter builds false trust.",
                "break_chain_action": "Break the chain here: Save payment proof and report at 1930 / cybercrime.gov.in.",
                "source": source_label,
            },
        ]
        learned = "What you learned: Real employers pay you — they never ask you to pay a fee to join."
    elif category == "lottery_scam":
        steps = [
            {
                "stage": "victim_action",
                "stage_label": "Step 1 · If You Click",
                "title": "You open a fake prize claim page",
                "summary": "The page congratulates you and asks for your name and phone details.",
                "manipulation_tactic": "Excitement over a huge surprise prize.",
                "break_chain_action": "Break the chain here: Close the page — you cannot win a draw you never joined.",
                "source": source_label,
            },
            {
                "stage": "scammer_move",
                "stage_label": "Step 2 · What Scammer Does Next",
                "title": "Asks for tax or prize-release fee",
                "summary": "Scammers claim you must pay a processing charge before receiving the prize money.",
                "manipulation_tactic": "Greed makes a small fee look worth it for a big reward.",
                "break_chain_action": "Break the chain here: Refuse to pay any fee to claim a prize.",
                "source": source_label,
            },
            {
                "stage": "possible_damage",
                "stage_label": "Step 3 · Possible Harm",
                "title": "Money lost with zero prize ever arriving",
                "summary": "You lose your money while scammers keep inventing new release fees.",
                "manipulation_tactic": "Sunk-cost trap keeps you paying more.",
                "break_chain_action": "Break the chain here: Stop all contact and call 1930 if you paid.",
                "source": source_label,
            },
        ]
        learned = "What you learned: Real prizes never ask the winner to pay money upfront."
    else:
        steps = [
            {
                "stage": "victim_action",
                "stage_label": "Step 1 · If You Click",
                "title": "You open a fake lookalike website",
                "summary": f"The link opens a fake page mimicking a trusted service ({scam_type}).",
                "manipulation_tactic": "Lookalike branding plus urgent warning.",
                "break_chain_action": "Break the chain here: Close the page without typing anything.",
                "source": source_label,
            },
            {
                "stage": "scammer_move",
                "stage_label": "Step 2 · What Scammer Does Next",
                "title": "Collects your login or personal details",
                "summary": "Whatever you type on the fake form goes straight to the scammer.",
                "manipulation_tactic": "Makes you feel you are fixing a real problem.",
                "break_chain_action": "Break the chain here: Never type passwords or codes on links from messages.",
                "source": source_label,
            },
            {
                "stage": "possible_damage",
                "stage_label": "Step 3 · Possible Harm",
                "title": "Account takeover or money stolen",
                "summary": "Scammers use your details to enter your real account or take money.",
                "manipulation_tactic": "They act fast before you notice anything wrong.",
                "break_chain_action": "Break the chain here: Lock your account and call 1930 immediately.",
                "source": source_label,
            },
        ]
        learned = "What you learned: Never log in through a link in an SMS or WhatsApp message."

    return {
        "id": "click_link",
        "label": "I click the link",
        "choice_label": "I click the link",
        "risk_level": "high",
        "prediction_label": "Predicted, not certain",
        "what_you_learned": learned,
        "source": source_label,
        "steps": steps,
    }


def _build_generic_branch(branch_id: str, category: str, scam_type: str, source_label: str) -> dict[str, Any]:
    """Return a scam-specific, plain-language branch (summary only, no scam script)."""
    if branch_id == "click_link":
        return _scam_specific_click_branch(category, scam_type, source_label)

    if branch_id == "share_otp":
        return {
            "id": "share_otp",
            "label": "I share OTP",
            "choice_label": "I share OTP",
            "risk_level": "high",
            "prediction_label": "Predicted, not certain",
            "what_you_learned": "What you learned: An OTP is a secret key — nobody real ever needs you to share it.",
            "source": source_label,
            "steps": [
                {
                    "stage": "victim_action",
                    "stage_label": "Step 1 · If You Share",
                    "title": "You share or type your secret OTP",
                    "summary": "You pass on the one-time code thinking it stops a problem or verifies you.",
                    "manipulation_tactic": "Fake authority or urgency pushes you to obey fast.",
                    "break_chain_action": "Break the chain here: Stop — OTPs approve logins or payments, never KYC.",
                    "source": source_label,
                },
                {
                    "stage": "scammer_move",
                    "stage_label": "Step 2 · What Scammer Does Next",
                    "title": "Uses your code right away on a live login",
                    "summary": "The scammer enters your OTP immediately to approve a transfer or account change.",
                    "manipulation_tactic": "May ask for one more OTP claiming the first one timed out.",
                    "break_chain_action": "Break the chain here: End the call or chat and stop reading out codes.",
                    "source": source_label,
                },
                {
                    "stage": "possible_damage",
                    "stage_label": "Step 3 · Possible Harm",
                    "title": "Immediate money loss or locked account",
                    "summary": "Money can leave your account right away or you get locked out.",
                    "manipulation_tactic": "Happens in seconds before you check your balance.",
                    "break_chain_action": "Break the chain here: Call your bank, dial 1930, and report on cybercrime.gov.in.",
                    "source": source_label,
                },
            ],
        }

    if branch_id == "pay":
        if category == "internship_scam":
            victim_desc = "You pay the fake internship registration or laptop kit fee."
            next_desc = "Scammer invents a second training or ID-card charge after your first payment."
            learned = "What you learned: Legitimate jobs and internships never charge upfront registration fees."
        elif category == "lottery_scam":
            victim_desc = "You pay a processing or tax fee to unlock the promised prize."
            next_desc = "Scammer demands bigger clearance charges, promising the prize will release next."
            learned = "What you learned: No real prize winner ever pays money to receive winnings."
        elif category == "delivery_scam":
            victim_desc = "You pay a small fee thinking it releases your parcel."
            next_desc = "Scammer either asks for larger customs fees or reuses the card/UPI details you entered."
            learned = "What you learned: Never pay parcel fees on unknown links; check your official order app."
        else:
            victim_desc = "You send the requested payment via UPI, QR code, or card."
            next_desc = "Scammer invents extra clearance or activation charges to take more money."
            learned = "What you learned: Paying once only tells scammers to ask for more — stop before the first rupee."

        return {
            "id": "pay",
            "label": "I pay",
            "choice_label": "I pay",
            "risk_level": "high",
            "prediction_label": "Predicted, not certain",
            "what_you_learned": learned,
            "source": source_label,
            "steps": [
                {
                    "stage": "victim_action",
                    "stage_label": "Step 1 · If You Pay",
                    "title": "You send the first requested fee",
                    "summary": victim_desc,
                    "manipulation_tactic": "False promise of a refund, job, prize, or quick fix.",
                    "break_chain_action": "Break the chain here: Cancel before entering your UPI PIN or card OTP.",
                    "source": source_label,
                },
                {
                    "stage": "scammer_move",
                    "stage_label": "Step 2 · What Scammer Does Next",
                    "title": "Asks for bigger follow-up payments",
                    "summary": next_desc,
                    "manipulation_tactic": "Makes you feel one more payment saves what you already spent.",
                    "break_chain_action": "Break the chain here: Do NOT pay a second time to recover the first amount.",
                    "source": source_label,
                },
                {
                    "stage": "possible_damage",
                    "stage_label": "Step 3 · Possible Harm",
                    "title": "Repeated money loss",
                    "summary": "Money moves rapidly across scammer accounts and is hard to recover later.",
                    "manipulation_tactic": "Rush and secrecy keep you from asking family.",
                    "break_chain_action": "Break the chain here: Save UTR/receipts, call 1930, and report at cybercrime.gov.in.",
                    "source": source_label,
                },
            ],
        }

    if branch_id == "install_app":
        return {
            "id": "install_app",
            "label": "I install the app",
            "choice_label": "I install the app",
            "risk_level": "high",
            "prediction_label": "Predicted, not certain",
            "what_you_learned": "What you learned: Never install APKs from chats or share your phone screen with strangers.",
            "source": source_label,
            "steps": [
                {
                    "stage": "victim_action",
                    "stage_label": "Step 1 · If You Install",
                    "title": "You install an unknown app or screen-share tool",
                    "summary": "The app lets a stranger view your screen or read your text messages.",
                    "manipulation_tactic": "Pretends to be helpful customer support.",
                    "break_chain_action": "Break the chain here: Delete the file and never install apps from WhatsApp/SMS.",
                    "source": source_label,
                },
                {
                    "stage": "scammer_move",
                    "stage_label": "Step 2 · What Scammer Does Next",
                    "title": "Watches your PINs and reads incoming SMS codes",
                    "summary": "The attacker silently reads your OTPs or watches while you open payment apps.",
                    "manipulation_tactic": "Keeps you distracted talking on the phone.",
                    "break_chain_action": "Break the chain here: Switch on Airplane Mode immediately and uninstall the app.",
                    "source": source_label,
                },
                {
                    "stage": "possible_damage",
                    "stage_label": "Step 3 · Possible Harm",
                    "title": "Full phone and money compromise",
                    "summary": "Attackers can steal verification codes and take money from linked apps.",
                    "manipulation_tactic": "Silent background access until you disconnect.",
                    "break_chain_action": "Break the chain here: Uninstall the app, change passwords on another phone, call 1930.",
                    "source": source_label,
                },
            ],
        }

    # verify_safely branch tailored to category
    if category == "delivery_scam":
        safe_where = "Open the shopping app (like Amazon/Flipkart) or official courier site yourself."
        safe_learned = "What you learned: Checking inside your shopping app shows real parcel status safely."
    elif category == "internship_scam":
        safe_where = "Check the company's official website careers page or email them directly."
        safe_learned = "What you learned: Always confirm job offers through official company websites."
    elif category == "lottery_scam":
        safe_where = "Check with family or search the official company website — never trust surprise prize texts."
        safe_learned = "What you learned: Pausing to verify stops surprise-prize traps cold."
    else:
        safe_where = "Open the official app yourself or call the customer-care number on your card/official site."
        safe_learned = "What you learned: Checking directly inside the official app keeps your money and codes safe."

    return {
        "id": "verify_safely",
        "label": "I verify first",
        "choice_label": "I verify first",
        "risk_level": "safe_action",
        "prediction_label": "Predicted, not certain",
        "what_you_learned": safe_learned,
        "source": source_label,
        "steps": [
            {
                "stage": "victim_action",
                "stage_label": "Step 1 · Safe Choice",
                "title": "You pause and check directly in the official app",
                "summary": safe_where,
                "manipulation_tactic": "Stops the scammer's rush trap.",
                "break_chain_action": "Break the chain here: Ignore links and phone numbers inside suspicious messages.",
                "source": source_label,
            },
            {
                "stage": "scammer_move",
                "stage_label": "Step 2 · What Happens Next",
                "title": "Fake warning disappears or real notice is confirmed",
                "summary": "If it was a scam, your official app shows nothing wrong; if real, you handle it safely there.",
                "manipulation_tactic": "Scammers only win when you stay inside their fake link or call.",
                "break_chain_action": "Break the chain here: Block and report the sender if your official app shows no alert.",
                "source": source_label,
            },
            {
                "stage": "possible_damage",
                "stage_label": "Step 3 · Likely Result",
                "title": "Your money and accounts stay protected",
                "summary": "Nothing private leaves your phone.",
                "manipulation_tactic": "Checking independently breaks every scam chain.",
                "break_chain_action": "Break the chain here: Share the Family Rescue Card to protect relatives too.",
                "source": source_label,
            },
        ],
    }


def build_rule_based_timeline(signals: dict[str, Any], *, is_generic_fallback: bool) -> dict[str, Any]:
    """Build either a no-scam-timeline view (for low-signal messages) or scam-specific fallback timeline."""
    status = signals["status"]
    category = signals.get("scam_category", "phishing_scam")

    if status == "no_strong_scam_signals":
        source_label = "rule-based"
        return {
            "mode": "no_scam_timeline",
            "mode_label": "No Scam Timeline Predicted (Low-Signal Message)",
            "prediction_label": "Predicted, not certain",
            "now_node": {
                "title": "Now: No Strong Scam Signs Found",
                "summary": "No fake link, fee ask, or OTP demand detected — still never 100% guaranteed safe.",
                "manipulation_tactic": "None clearly found.",
                "break_chain_action": "Verify safely: Open your official app directly if you need to check anything.",
                "source": source_label,
            },
            "branches": [
                _build_generic_branch("verify_safely", category, signals["scam_type"], source_label),
            ],
        }

    source_label = "rule-based (generic fallback)" if is_generic_fallback else "rule-based"
    mode = "generic_fallback" if is_generic_fallback else "rule_based_only"
    mode_label = (
        f"Generic Rule-Based Fallback ({signals['scam_type']})"
        if is_generic_fallback
        else f"Rule-Based Timeline ({signals['scam_type']})"
    )

    branches = [
        _build_generic_branch(branch_id, category, signals["scam_type"], source_label)
        for branch_id in signals["relevant_branches"]
        if branch_id in ALLOWED_BRANCH_IDS
    ]

    return {
        "mode": mode,
        "mode_label": mode_label,
        "prediction_label": "Predicted, not certain",
        "now_node": {
            "title": f"Now: {signals['scam_type']} Signs Found",
            "summary": signals["what_scammer_wants"],
            "manipulation_tactic": "Uses rush, fear, reward, or a trusted name.",
            "break_chain_action": f"Break the chain here: {signals['one_thing_to_do_now']}",
            "source": source_label,
        },
        "branches": branches,
    }
