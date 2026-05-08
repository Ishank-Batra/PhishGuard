# 🛡️ PhishGuard — AI-Powered Phishing Detector

A machine learning web application that detects phishing URLs and suspicious emails in real-time.

Built as a cybersecurity project using Python, scikit-learn, and Flask.

---

## 🚀 Features

- **URL Scanner** — Analyzes 87 features of any URL to detect phishing attempts
- **Email Scanner** — Scans email content for urgency language, spoofed senders, and suspicious links
- **Risk Classification** — Labels threats as Safe / Caution / Suspicious / Phishing
- **Red Flag Detection** — Shows exactly which patterns triggered the alert
- **96.94% Model Accuracy** — Trained on 11,430 real phishing and legitimate URLs

---

## 🧠 How It Works

### URL Detection
Extracts 87 features from a URL including:
- Domain structure (hyphens, subdomains, IP usage)
- Suspicious keywords (login, verify, banking, confirm)
- HTTPS presence, URL length, special characters
- TLD analysis, shortening services

Runs through a **Random Forest classifier** trained on the [Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset).

### Email Detection
Rule-based analysis checking for:
- Urgency language and threats
- Spoofed sender domains
- Suspicious links in body
- Requests for sensitive information
- Generic greetings

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python, Flask |
| ML Model | scikit-learn (Random Forest) |
| Feature Extraction | tldextract, regex, urllib |
| Frontend | HTML, CSS, JavaScript |
| Dataset | Kaggle - Web Page Phishing Detection |

---

## ⚙️ Setup & Run

```bash
# Clone the repo
git clone https://github.com/Ishank-Batra/PhishGuard.git
cd PhishGuard

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Mac/Linux

# Install dependencies
pip install -r requirements.txt

# Train the model (first time only)
python train_model.py

# Run the app
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

---

## 📦 Requirements

Generate with:
```bash
pip freeze > requirements.txt
```

---

## 📊 Model Performance

| Metric | Score |
|--------|-------|
| Accuracy | 96.94% |
| Precision (Phishing) | 97% |
| Recall (Phishing) | 96% |
| F1 Score | 97% |
| Training Size | 9,144 URLs |
| Test Size | 2,286 URLs |

---

## 👨‍💻 Author

**Ishank Batra** — BCA 2nd Year,  
[GitHub](https://github.com/Ishank-Batra) • [LinkedIn](https://www.linkedin.com/in/ishank-batra-i7b7/)

---

## ⚠️ Disclaimer

This tool is built for educational purposes. Always use professional security tools for production environments.