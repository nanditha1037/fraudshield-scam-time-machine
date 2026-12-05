# fraudshield-scam-time-machine
AI-assisted app that lets you safely simulate SMS and WhatsApp scams and learn how to stop them. Built with Flask and Gemini.
# FraudShield: Scam Time Machine

**Live the scam safely, before it happens to you.**

FraudShield is an AI-assisted web app that helps people check suspicious SMS and WhatsApp messages before they act.

## Features

- **Risk check:** risk signal, scam type and a safe action
- **Scam X-Ray:** highlights warning phrases and explains them
- **Phone simulation:** walk through what could happen next, then "Break the Chain"
- **Pressure Meter:** shows urgency, fear, greed and authority tactics
- **Family Rescue Card:** warnings in English, Hindi and Kannada
- **I Already Did It:** recovery steps for people who have already acted

## Tech stack

Python, Flask, HTML, CSS, JavaScript, Google Gemini API

## Run locally

```bash
git clone https://github.com/YOUR_USERNAME/fraudshield-scam-time-machine.git
cd fraudshield-scam-time-machine
pip install -r requirements.txt
```

Create a `.env` file in the project folder:

```
GEMINI_API_KEY=your_key_here
```

Start the app:

```bash
python app.py
```

Open http://127.0.0.1:5000

## Safety and privacy

- Submitted links are never opened.
- The app does not store messages. When AI is enabled, message text is sent to Google Gemini for analysis.
- If Gemini is unavailable, rule-based checks are used.
- Results can be wrong. No message is guaranteed safe. Verify through official apps or websites.

## Report cyber fraud (India)

Call **1930** or visit https://cybercrime.gov.in
