# Aegis-DLP

**Real-Time Endpoint-Based Data Leakage Prevention for Enterprises**

Final Year Project — BS Cyber Security, National Cyber Security Academy, Air University, Islamabad

---

## Overview

Aegis-DLP is a real-time, endpoint-based Data Leakage Prevention (DLP) system built to detect and stop insider data exfiltration on Windows workstations. It monitors what an employee sees on screen, copies to the clipboard, connects via USB, pairs over Bluetooth, and sends through email, then correlates all of this into a single per-user risk score for the security team.

Traditional tools like firewalls, email filters, and network intrusion detection systems only see data as it crosses the network. They cannot see what an employee is viewing on screen, what has been copied to the clipboard, or what device was just plugged in. Aegis-DLP closes that visibility gap directly at the endpoint, where the leak actually happens.

The system targets ecommerce organizations, where customer and payment data protection is critical.

### Expected Outcomes

| Metric | Target |
|---|---|
| Detected data exfiltration attempts blocked | ≥ 90% |
| USB mass-storage file transfer block rate | 100% |
| PII detection precision / recall | ≥ 90% / ≥ 85% |
| Phishing detection precision / recall | ≥ 88% / ≥ 85% |
| System-wide false positive rate | < 5% |
| Audit log event capture rate | 100% (< 1% event loss) |

---

## Key Features

Aegis-DLP is built around **eight core detection modules**, a **SOC dashboard with audit log**, and **two analyst-facing add-ons**.

### Core Modules

1. **Endpoint Agent** — A lightweight Python background service on each Windows workstation. Captures screenshots, clipboard events, and USB device metadata, then encrypts and transmits everything to the backend. All heavy processing happens server-side to keep the agent's footprint minimal and tamper-resistant.

2. **OCR and Screen Intelligence Engine** — Extracts on-screen text with Tesseract OCR and classifies it for PII (card numbers, national IDs, IBANs, emails, phone numbers) and phishing pages using a trained classifier.

3. **Camera Lens Detection and Screen Blackout** — Uses OpenCV and YOLOv8-nano on the workstation webcam feed to detect a phone or camera lens pointed at the screen and instantly blanks the display to stop physical photo exfiltration.

4. **USB Charge-Only Enforcement** — Blocks mass-storage class (0x08) USB devices at the driver level using WinUSB null-driver binding, while still allowing charging current through.

5. **Bluetooth Device Classification Engine** — Inspects every paired device's Class of Device and service profile, permitting only HID and audio devices while flagging and blocking spoofed devices.

6. **Email DLP Module** — Intercepts outbound Gmail and Outlook traffic and scans subject, body, and attachments for PII and order data before it leaves the organization.

7. **UEBA-lite Behavioral Engine** — Builds a rolling per-user behavioral baseline (clipboard frequency, after-hours activity, session duration) and flags statistically anomalous deviations.

8. **Event Processing and Risk Scoring Engine** — Aggregates signals from every module into one composite 0–100 risk score, triggering tiered alerts and automated enforcement at configurable thresholds.

### Presentation Layer

- **SOC Dashboard and Audit Log** — A real-time React dashboard showing per-user risk scores, active alerts, and a tamper-resistant PostgreSQL audit trail aligned with GDPR Article 88 and PCI-DSS Section 12.10.

### Add-Ons

- **Explainability UI** — Surfaces the full reasoning chain behind every alert: contributing signals, weights, user context from AD/LDAP, and the evidence that triggered the score.
- **Alert Triage Assistant** — A chat interface embedded in the SOC dashboard that lets analysts ask natural-language questions and get answers grounded directly in the PostgreSQL audit log.

---

## Tech Stack

**Languages**
- Python 3.11 — Endpoint Agent, OCR pipeline, ML classifiers, UEBA engine, risk scoring, FastAPI backend
- C — low-level WinUSB null-driver binding, interfaced via ctypes
- JavaScript (React.js 18) — SOC dashboard frontend
- SQL — PostgreSQL queries for audit log, baselines, and alert history

**Frameworks & Libraries**
- FastAPI — backend event ingestion and dashboard API
- React.js 18 — SOC dashboard SPA
- Tesseract OCR 5.x — on-screen text extraction
- scikit-learn — PII, phishing, and Bluetooth-spoofing classifiers
- OpenCV + YOLOv8-nano (Ultralytics) — camera lens detection
- WinUSB / libusb — USB driver-level enforcement
- Windows Bluetooth API — device inspection and unpairing
- Gmail API / Microsoft Graph API — outbound email interception
- WebSocket (via FastAPI) — real-time dashboard push
- Rust (optional) — high-throughput API gateway for high-volume deployments
- Apache Kafka (optional) — scalable event ingestion backbone
- AD/LDAP — user role and context enrichment

**Database**
- PostgreSQL 15 — tamper-resistant audit log, UEBA baselines, alert records, device allow-lists (chosen for ACID compliance, row-level security, and JSONB support)

**Datasets**
- PhishTank — phishing URL/page classifier training and evaluation
- CERT Insider Threat Dataset v6.2 — UEBA-lite behavioral validation
- UNSW-NB15 — Bluetooth/network anomaly detection
- Custom regex rule sets — Luhn-validated card numbers, IBANs, national IDs, phone numbers, emails

**Development & Testing**
- GitHub — version control, mandatory PR review before merging to `main`
- Visual Studio Code
- VMware Workstation 17 (Windows 10/11 VMs for safe Endpoint Agent and driver testing)
- Pytest — minimum 70% code coverage target

---

## Project Structure

```
Aegis-DLP/
├── endpoint-agent/        # Windows agent: screen, clipboard, USB, Bluetooth capture
├── backend/                # FastAPI server: ingestion, risk scoring, enforcement dispatch
├── ml-models/               # OCR pipeline, PII/phishing/BT classifiers, UEBA engine
├── dashboard/               # React SOC dashboard frontend
├── database/                # PostgreSQL schema, migrations
├── docs/                    # Project documentation, diagrams, reports
└── tests/                   # Pytest unit and integration tests
```

*(Adjust this tree to match your actual repo layout once the codebase is structured.)*

---

## Getting Started

### Prerequisites

- Windows 10/11 (for Endpoint Agent testing — VMware recommended)
- Python 3.11+
- Node.js 18+ and npm
- PostgreSQL 15
- Tesseract OCR 5.x

### Setup

```bash
# Clone the repository
git clone https://github.com/<your-org>/Aegis-DLP.git
cd Aegis-DLP

# Backend
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
uvicorn main:app --reload

# Dashboard
cd ../dashboard
npm install
npm start

# Endpoint Agent (run on a Windows test VM)
cd ../endpoint-agent
pip install -r requirements.txt
python agent.py
```

*(Update commands once actual entry points and folder names are finalized.)*

---

## Team

| Name | Role |
|---|---|
| Malaika Arif 
| Affaf Ahmad 
| Eiman Javed 

**Supervisor:** Mr. Syed Muhammad Sajjad
**Co-Supervisor:** Ms. Hina Batool

Department of Cyber Security, National Cyber Security Academy, Air University, Islamabad

---

## License

*(Add a license — e.g. MIT, Apache 2.0 — once decided, or mark as private/academic use only.)*
