# FraudShield: Scam Time Machine

> **"Live the scam safely, before it happens to you."**  
> Other tools tell you a message is a scam. FraudShield simulates what is likely to happen next inside a safe phone mockup, and lets you break the chain.

---

## Demo Flow

1. **Paste or Pick a Sample**: Paste an SMS/WhatsApp message or click **KYC Suspension Scam**, **Fake Internship Scam**, or **Genuine Bank Notice**.
2. **Instant Verdict Summary**: Displays risk level (icon + text), scam type, what the scammer wants, and one safe action right now.
3. **Interactive Phone Mockup (`SIMULATION`)**:
   - Initially previews the message inside a smartphone frame with suspicious phrases highlighted (never clickable).
   - Shows only relevant path cards: **I click the link**, **I pay**, **I share OTP**, **I install the app**, and **I verify first**.
   - Clicking a path card steps through **Scene 1 → Scene 2 → Scene 3** with a **Next** button, one-line explanations, step icons, and a rising risk meter (`35% → 70% → 100%`).
   - All scenes are strictly marked **`SIMULATION`** with no real logos, no input fields, no links, and no data collection.
4. **Break the Chain**: Clicking the red **`🛑 BREAK THE CHAIN`** button snaps the timeline, turns the phone screen and risk meter **green**, and highlights the safe action.
5. **Three Warning Signs**: Ends every path with three plain-language warning signs to remember.

### Extra Tools (Tabbed)
- **Scam X-Ray**: Highlights trigger phrases with plain reasons and source attribution.
- **Pressure Meter**: Scores Urgency, Fear, Greed, and Authority (0–100) backed by exact quoted evidence.
- **Family Rescue Card**: Copy or share a short warning in **English**, **Hindi**, or **Kannada**.
- **"I Already Did It"**: Opens on demand, asks what happened (`clicked`, `paid`, `shared OTP`, `installed app`), and displays tailored recovery steps including India's **1930** helpline and **cybercrime.gov.in**.

---

## AI, Reliability & Safety

- **Hybrid Rules + Gemini AI**: Loads `GEMINI_API_KEY` from `.env` (gitignored) and uses `gemini-3.5-flash-lite` (with automatic fallback to `gemini-4-hydrogen` on 404/429/503).
- **Strict JSON & Safety Validation**: Validates Gemini responses with `jsonschema` plus safety checks (rejecting ready-to-send scam scripts, absolute-safety promises, or fabricated timelines on genuine messages).
- **Rule-Based Fallback**: If Gemini is unconfigured, offline, or fails validation, the entire phone simulation and extra tools still work using scam-specific rules, clearly labelled.
- **Untrusted Data & Privacy**:
  - Submitted links are defanged (`hxxp://...[.]...`) and never opened.
  - Messages are wrapped in `<UNTRUSTED_MESSAGE_DATA>` delimiters in Gemini prompts and rendered with `textContent` in the browser.
  - Messages are never stored on disk, in databases, or in logs; the UI states clearly when messages are sent to Google Gemini for analysis.
  - Genuine/low-signal messages never invent a scam story and never guarantee 100% safety.

---

## Setup & Running Locally

1. **Create and activate a virtual environment**:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
3. **Configure `.env`**:
   ```powershell
   Copy-Item .env.example .env
   ```
   Set `GEMINI_API_KEY` inside `.env` (or leave it unset to run in rule-based fallback mode).
4. **Run tests**:
   ```powershell
   pytest -v
   ```
5. **Start Flask**:
   ```powershell
   python app.py
   ```
   Open **http://127.0.0.1:5000** in your browser.
