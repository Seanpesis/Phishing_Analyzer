# Phishing Analyzer

A Python script to analyze suspicious email files for phishing indicators. It extracts URLs, domains, and IP addresses from the email and checks them against VirusTotal for threat intelligence.

## Features

- Email header analysis (From, To, Subject, Authentication-Results)
- Extraction of Indicators of Compromise (IOCs):
  - URLs
  - Domains
  - IP addresses
- Threat intelligence lookup using VirusTotal API

## Requirements

- Python 3.x
- VirusTotal API key

## Installation

1. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

2. Obtain a VirusTotal API key from [VirusTotal](https://www.virustotal.com/).

3. Replace the placeholder API key in `phishing_analyzer.py`:
   ```python
   VT_API_KEY = 'YOUR_VIRUSTOTAL_API_KEY_HERE'
   ```

## Usage

Place your suspicious email file as `suspicious_email.eml` in the same directory, or modify the `EMAIL_FILE` variable.

Run the script:
```
python phishing_analyzer.py
```

The script will output the analysis results, including extracted IOCs and VirusTotal checks.

## Notes

- The script includes rate limiting delays to comply with VirusTotal API limits.
- Ensure your API key has sufficient credits for the number of checks.
