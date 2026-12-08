# 🛡️ Phishing Email Analyzer

A Python web tool that analyzes raw `.eml` files and returns a phishing risk score (0–100) with plain-English explanations.

Built as a cybersecurity portfolio project. Upload a suspicious email, get a score, a verdict, and the specific reasons why.

---

## Screenshots

![Phishing Email Analyzer UI](screenshots/01-home.png)

| High Risk (phishing detected) | Low Risk (legitimate email) |
|---|---|
| ![High Risk](screenshots/02-high-risk.png) | ![Low Risk](screenshots/03-low-risk.png) |

<details>
<summary>View raw header analysis</summary>

![Raw details](screenshots/04-raw-details.png)

</details>

___


## Features

- **SPF / DKIM / DMARC** authentication checks
- **From vs Reply-To** domain mismatch detection
- **Disposable Reply-To domains** (e.g., mailinator.com)
- **Malformed domains** (no dot, suspicious TLDs)
- **Display-name brand impersonation** (e.g., "Amazon" sent from a random domain)
- **Domain age** via WHOIS — flags domains under 30 days old
- **Typosquatting** detection with RapidFuzz against top brands
- **Urgency keyword** detection ("urgent", "verify your account", etc.)
- **Downloadable JSON report**

---

## Tech stack

| Layer | Tool |
|---|---|
| Language | Python 3.13 |
| Email parsing | `email` standard library (`policy.default`) |
| HTML parsing | BeautifulSoup + lxml |
| WHOIS | `python-whois` |
| Fuzzy matching | RapidFuzz |
| Web UI | Streamlit |
| Output | CSV / JSON |

---

## How to run locally

```bash
git clone https://github.com/YOUR_USERNAME/phishing-analyzer.git
cd phishing-analyzer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
