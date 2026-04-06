import email
from email import policy
import re
import requests
import os
from urllib.parse import urlparse
import time

VT_API_KEY = 'b80461adba2aaee9b7c8a3d9a8f45435e709f82cef13ddd7cf1a2ce3e9e5a0b6'
EMAIL_FILE = 'suspicious_email.eml'

def extract_ips(text):
    ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    return list(set(ip_pattern.findall(text)))

def extract_urls(text):
    url_pattern = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?:/[-\w.%]*)*')
    return list(set(url_pattern.findall(text)))

def extract_domains(urls):
    domains = set()
    for url in urls:
        try:
            domain = urlparse(url).netloc
            if domain:
                domains.add(domain)
        except:
            continue
    return list(domains)

def check_indicator_virustotal(indicator, indicator_type="ip"):
    if VT_API_KEY == 'YOUR_VIRUSTOTAL_API_KEY_HERE':
        return "API Key missing."
        
    if indicator_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
        
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            malicious = data['data']['attributes']['last_analysis_stats']['malicious']
            suspicious = data['data']['attributes']['last_analysis_stats']['suspicious']
            return f"Malicious: {malicious} | Suspicious: {suspicious}"
        elif response.status_code == 429:
            return "Error: Rate Limit Exceeded (Too many requests)."
        else:
            return f"Error: HTTP {response.status_code}"
            
    except requests.exceptions.Timeout:
        return "Error: Connection Timed Out."
    except Exception as e:
        return f"Request failed: {str(e)}"

def analyze_email(filepath):
    print("="*60)
    print(f"[*] Starting Advanced Phishing Analysis for: {filepath}")
    print("="*60)

    if not os.path.exists(filepath):
        print("[!] Error: Email file not found.")
        return

    with open(filepath, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    print("\n[1] HEADER ANALYSIS:")
    print(f"From: {msg['From']}")
    print(f"To: {msg['To']}")
    print(f"Subject: {msg['Subject']}")
    
    auth_results = msg['Authentication-Results']
    if auth_results:
        print(f"Auth Results: {auth_results}")
    else:
        print("[!] No Authentication-Results found!")

    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ['text/plain', 'text/html']:
                try: body_text += part.get_content()
                except: pass
    else:
        body_text = msg.get_content()

    print("\n[2] EXTRACTING IOCs:")
    urls = extract_urls(body_text)
    domains = extract_domains(urls)
    ips = extract_ips(body_text)

    print(f"[*] Found {len(urls)} URLs.")
    for u in urls: print(f"  - {u}")
    
    print(f"[*] Extracted {len(domains)} Domains.")
    for d in domains: print(f"  - {d}")

    print(f"[*] Found {len(ips)} IPs.")
    for ip in ips: print(f"  - {ip}")

    print("\n[3] THREAT INTELLIGENCE (VirusTotal):")
    
    print("--- Checking Domains ---")
    for domain in domains:
        print(f"[*] {domain} -> ", end="")
        print(check_indicator_virustotal(domain, "domain"))
        time.sleep(15)

    print("--- Checking IPs ---")
    for ip in ips:
        if not ip.startswith('192.168.') and not ip.startswith('10.'):
            print(f"[*] {ip} -> ", end="")
            print(check_indicator_virustotal(ip, "ip"))
            time.sleep(15)

    print("\n" + "="*60)
    print("[*] Analysis Complete.")
    print("="*60)

if __name__ == '__main__':
    analyze_email(EMAIL_FILE)