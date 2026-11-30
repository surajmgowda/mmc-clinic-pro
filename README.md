# MMC Clinic Pro v2.1 — Male Madeshwara Clinic Management System

A responsive, production-ready OPD & clinic management web application for **Male Madeshwara Clinic** — designed for mobile phones, tablets, and desktop browsers.

## Features Included in v2.1
- **Core Clinical & Operations**: Live OPD Token Queue, Fullscreen Waiting-Room TV Board, Patient Registry (QR, Family Links, Duplicate Merge), Appointments (List & 7-Day Grid), OPD Consultation & Letterhead Printouts (OPD Card, Rx, Investigations, Receipt), Lab Results with High/Low flags, Follow-ups & Recall, Pediatrics (WHO/IAP Growth Chart, Weight-Based Dose Calculator, IAP Vaccines, Milestones), Antenatal Care (ANC), Billing & Daily Cash, Certificates & Specialist Referrals, Clinic Operations (Stock, Expenses, Roster, Handover, IDSP Notifiable Register), Reports & CSV Export, EN / ಕನ್ನಡ i18n, Dark Mode, and `Ctrl+K` Command Palette.
- **ABDM / ABHA Health ID Integration**: Store 14-digit ABHA IDs & ABHA addresses on patient profiles, print them on OPD letterheads, and export ABDM/FHIR-structured digital prescriptions.
- **Real-Time Drug-Allergy & Drug-Interaction Alerts**: Automatically flags severe allergy conflicts (e.g., Penicillin → Amoxicillin, Sulfa, NSAIDs) and moderate drug-drug or condition cautions live inside the Prescription Builder.
- **Dynamic UPI Payment QR Codes**: Configurable clinic UPI ID with instant scan-to-pay UPI QR modal in Billing and embedded UPI QR on printed receipts.
- **Voice-to-Text Clinical Dictation**: Hands-free Indian English (`en-IN`) dictation for Examination Notes and Patient Advice using the browser Web Speech API.
- **Daily Appointment & Follow-up Reminder Hub**: Batch reminder queue for tomorrow's appointments and overdue follow-ups with 1-click WhatsApp dispatch, reminded status tracking, and optional server-side daily reminder scheduler.
- **Automated Daily Database Snapshots**: PostgreSQL `clinic_backups` table (retaining up to 30 snapshots) with `/api/backups` endpoints and in-app Snapshot History & Restore.

## Quick Start
```bash
npm install
export DATABASE_URL="postgres://user:pass@host:5432/dbname"
export SESSION_SECRET="generate-a-long-random-hex-secret"
export SITE_USER="mmc"
export SITE_PASS="choose-a-strong-password"
npm start
```
