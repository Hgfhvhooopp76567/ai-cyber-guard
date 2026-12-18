import ipaddress
import json
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from google import genai
from pydantic import BaseModel

app = FastAPI(title="AI Cyber Guard - Dual Agent")


class ScanRequest(BaseModel):
    url: str
    authorized: bool


def clean_domain(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower().strip()
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="सही वेबसाइट डोमेन डालें (जैसे example.com)")
    return domain


def verify_public_target(domain: str) -> str:
    try:
        ip = socket.gethostbyname(domain)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
            raise HTTPException(status_code=400, detail="प्राइवेट या लोकल IP स्कैन करने की अनुमति नहीं है।")
        return ip
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="डोमेन नहीं मिला। कृपया वेबसाइट का नाम जांचें।")


def check_ssl(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry - datetime.now(timezone.utc)).days
                return {"valid": True, "days_left": days_left}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def check_headers(domain: str) -> dict:
    important_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
    ]
    try:
        resp = requests.get(
            f"https://{domain}",
            timeout=8,
            headers={"User-Agent": "AICyberGuard-PassiveScanner/2.0"},
        )
        headers = resp.headers
        present = {h: (h in headers) for h in important_headers}
        return {
            "status_code": resp.status_code,
            "security_headers": present,
            "server_exposed": headers.get("Server", "Hidden"),
            "powered_by_exposed": headers.get("X-Powered-By", "Hidden"),
        }
    except Exception as e:
        return {"error": str(e), "security_headers": {h: False for h in important_headers}}


def check_email_dns(domain: str) -> dict:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    spf_found = False
    dmarc_found = False

    try:
        for rdata in resolver.resolve(domain, "TXT"):
            if "v=spf1" in str(rdata).lower():
                spf_found = True
    except Exception:
        pass

    try:
        for rdata in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            if "v=dmarc1" in str(rdata).lower():
                dmarc_found = True
    except Exception:
        pass

    return {"spf": spf_found, "dmarc": dmarc_found}


def calculate_score(ssl_res: dict, hdr_res: dict, dns_res: dict) -> int:
    score = 0
    if ssl_res.get("valid"):
        score += 30
    sec_hdrs = hdr_res.get("security_headers", {})
    score += sum(10 for ok in sec_hdrs.values() if ok)
    if hdr_res.get("server_exposed") == "Hidden":
        score += 10
    if dns_res.get("spf"):
        score += 10
    if dns_res.get("dmarc"):
        score += 10
    return score


def run_groq_watchman(domain: str, score: int, data: dict) -> str:
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return "GROQ_API_KEY सेट नहीं है। Render की Environment सेटिंग्स में अपनी Groq Key जोड़ें।"

    model_name = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model_name,
        "messages": [
            {
                "role": "system",
                "content": (
                    "तुम एक तेज़ Cybersecurity Watchman AI हो। "
                    "केवल 4-5 छोटी लाइनों में सरल हिंदी में बताओ: "
                    "1) खतरे का स्तर (LOW / MEDIUM / HIGH), "
                    "2) सबसे बड़े 2-3 Red Flags जो तुरंत ध्यान मांगते हैं।"
                ),
            },
            {
                "role": "user",
                "content": f"Domain: {domain}\nScore: {score}/100\nScan Data: {json.dumps(data, ensure_ascii=False)}",
            },
        ],
        "temperature": 0.2,
        "max_tokens": 300,
    }
    try:
        resp = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers=headers,
            json=payload,
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
    except Exception as e:
        return f"Watchman Agent (Groq) से जुड़ने में समस्या आई: {str(e)}"


def run_gemini_advisor(domain: str, score: int, data: dict, watchman_alert: str) -> str:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "GEMINI_API_KEY सेट नहीं है। Render की Environment सेटिंग्स में अपनी Gemini Key जोड़ें।"

    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    prompt = f"""
तुम एक सीनियर Cybersecurity Advisor AI हो।
तुम्हारे साथी Watchman Agent ने नीचे दी गई वेबसाइट ({domain}) पर यह अलर्ट दिया है:
---
{watchman_alert}
---
तकनीकी स्कैन डेटा (Score: {score}/100):
{json.dumps(data, ensure_ascii=False)}

अब वेबसाइट के मालिक के लिए सरल हिंदी में 2 स्पष्ट हिस्सों में रिपोर्ट लिखो:
1. इन कमज़ोरियों से क्या नुकसान हो सकता है (आसान उदाहरण के साथ)
2. इन्हें ठीक करने के स्टेप-बाय-स्टेप उपाय (अगर कोई हेडर या DNS रिकॉर्ड जोड़ना है तो उसका छोटा सैंपल भी दें)
"""
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(model=model_name, contents=prompt)
        return response
