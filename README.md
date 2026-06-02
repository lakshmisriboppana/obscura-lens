# ObscuraLens 

ObscuraLens is a manual website risk review dashboard built with Flask, HTML, CSS, and JavaScript. It helps inspect suspicious URLs, pasted website text, and raw HTML for phishing, scam, impersonation, credential theft, and payment fraud signals.

---

## Features

- Manual URL analysis
- Manual pasted website text analysis
- Manual raw HTML analysis
- URL signal detection
- Suspicious text detection
- Suspicious form and HTML detection
- Brand impersonation detection
- Risk score and risk level output
- Confidence estimate
- Recommended action output
- Sidebar dashboard UI
- Score ring visualization
- Local scan history
- Trusted domains list
- Local settings persistence
- Flask backend API

---

## Tech Stack

- Python
- Flask
- HTML
- CSS
- JavaScript

---

## Project Structure

```text
obscuralens-web/
├── app.py
├── analyzer.py
├── requirements.txt
├── data/
│   ├── keywords.py
│   ├── brands.py
│   ├── risky_tlds.py
│   ├── shorteners.py
│   └── mock_scam_domains.py
├── templates/
│   └── index.html
└── static/
    ├── style.css
    └── app.js
