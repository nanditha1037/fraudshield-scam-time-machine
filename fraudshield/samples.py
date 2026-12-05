"""Built-in sample messages for testing FraudShield (KYC, fake internship, genuine)."""

from __future__ import annotations

SAMPLE_MESSAGES = [
    {
        "id": "kyc_scam",
        "label": "KYC Suspension Scam",
        "category": "Bank / KYC Phishing",
        "text": (
            "URGENT ALERT: Your SBI Bank YONO account will be BLOCKED today at 6:00 PM "
            "due to pending PAN KYC verification. Update immediately at "
            "http://sbi-kyc-update.invalid/verify and enter your OTP to avoid permanent suspension."
        ),
    },
    {
        "id": "fake_internship",
        "label": "Fake Internship Scam",
        "category": "Job / Fee Fraud",
        "text": (
            "Congratulations! You are shortlisted by Google India Campus Hiring Partner for a "
            "Work-From-Home Data Analyst Internship (Stipend Rs. 35,000/month). "
            "Limited 5 seats left! Pay Rs. 999 refundable registration & laptop kit fee within 2 hours "
            "via http://intern-offer-portal.invalid/pay to confirm your offer letter."
        ),
    },
    {
        "id": "genuine_message",
        "label": "Genuine Bank Notice",
        "category": "Informational / Low Signal",
        "text": (
            "Dear Customer, your monthly e-statement for savings account ending XX4821 for November "
            "has been generated. Open your official bank mobile app directly to view it. "
            "Bank staff never call or ask for OTP, PIN, or password."
        ),
    },
]
