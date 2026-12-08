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


## How It Works

User uploads .eml file
        ↓
Parse headers + HTML body + URLs
        ↓
Checks:
  · SPF / DKIM / DMARC authentication
  · From vs Reply-To mismatch
  · Disposable Reply-To domains
  · Malformed domains (no dot)
  · Brand impersonation (display name vs domain)
  · URL domain age (WHOIS)
  · Typosquatting (RapidFuzz)
  · Urgency keywords
        ↓
Weighted score (0–100) → Low / Medium / High Risk
        ↓
Report with per-check explanations + downloadable JSON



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
git clone https://github.com/Arju-un/phishing-analyzer.git
cd phishing-analyzer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
streamlit run app.py

```


## Test Results

Tested against **10 phishing samples** and **10 legitimate emails**.

| Metric | Result |
|---|---|
| Phishing detected | **8/10 (80%)** |
| False positives | **0/10 (0%)** |

_____


### Why 2 were missed

Both misses scored exactly 30 — right at the Low Risk threshold:

- **`phish-4`** — malformed From/Reply domains (no dots). The mismatch was detected, but the malformed-domain bonus didn't fire.
- **`phish-8`** — failed only SPF and DKIM with no other signals.

**Trade-off:** Lowering the Low Risk threshold would catch both, but risks false positives on legitimate mail. I chose higher precision (0 false positives) over maximum recall (80% detection). In production, I'd tune against a larger labeled corpus.

---

## Known Limitations

- **Unicode homoglyph spoofing** (e.g., Cyrillic "МетаМаsk") is not normalized before brand matching — a display name with lookalike characters may not be caught.
- **Missing DKIM/DMARC records** (`dkim=none`, `dmarc=none`) are not penalized as strongly as explicit failures.
- **No attachment analysis** — malicious PDFs, Office macros, or embedded executables are not scanned.
- **No URL reputation lookup** — VirusTotal/URLhaus integration is not yet implemented.
- **Brand list is small** — only 8 brands in the typosquatting list.
- **WHOIS lookups** can be slow or fail for some TLDs (the code handles failures gracefully).
- **Header-only analysis** — emails from compromised legitimate accounts that pass all authentication will not be flagged.


## Future Improvements

- VirusTotal API integration for URL and attachment hash reputation
- Unicode normalization for homoglyph-resistant brand matching
- Attachment scanning (hash + static analysis for macros)
- SQLite caching for WHOIS lookups
- ML classifier trained on a labeled phishing corpus (Nazario, phishing_pot)
- Batch test runner (already prototyped in `auto_test.py`)


## Project Structure

```text
phishing-analyzer/
├── app.py               # Streamlit web UI
├── analyzer.py          # Core parsing, checks, and scoring
├── auto_test.py         # Batch test runner (CSV output)
├── requirements.txt     # Python dependencies
├── screenshots/         # README screenshots
└── README.md

```

---


## Disclaimer

This tool is for educational and portfolio purposes. It is not a substitute for a production email security gateway.
