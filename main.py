import ipaddress, json, os, socket, ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import dns.resolver, requests
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from google import genai
from pydantic import BaseModel

app = FastAPI(title="AI Cyber Guard")


class ScanRequest(BaseModel):
    url: str
    authorized: bool


def clean_domain(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    domain = (urlparse(url).hostname or "").lower().strip()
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
                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                return {"valid": True, "days_left": (exp - datetime.now(timezone.utc)).days}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def check_headers(domain: str) -> dict:
    keys = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]
    try:
        r = requests.get(f"https://{domain}", timeout=8, headers={"User-Agent": "AICyberGuard/2.0"})
        return {
            "status_code": r.status_code,
            "security_headers": {k: (k in r.headers) for k in keys},
            "server_exposed": r.headers.get("Server", "Hidden"),
            "powered_by_exposed": r.headers.get("X-Powered-By", "Hidden"),
        }
    except Exception as e:
        return {"error": str(e), "security_headers": {k: False for k in keys}}


def check_email_dns(domain: str) -> dict:
    res = dns.resolver.Resolver()
    res.lifetime = 5.0
    spf = dmarc = False
    try:
        spf = any("v=spf1" in str(r).lower() for r in res.resolve(domain, "TXT"))
    except Exception:
        pass
    try:
        dmarc = any("v=dmarc1" in str(r).lower() for r in res.resolve(f"_dmarc.{domain}", "TXT"))
    except Exception:
        pass
    return {"spf": spf, "dmarc": dmarc}


def calculate_score(ssl_res: dict, hdr_res: dict, dns_res: dict) -> int:
    score = 30 if ssl_res.get("valid") else 0
    score += sum(10 for ok in hdr_res.get("security_headers", {}).values() if ok)
    score += 10 if hdr_res.get("server_exposed") == "Hidden" else 0
    score += 10 if dns_res.get("spf") else 0
    score += 10 if dns_res.get("dmarc") else 0
    return score


def run_vajra_agent(domain: str, score: int, data: dict) -> str:
    key = os.getenv("GROQ_API_KEY")
    if not key:
        return "Vajra AI की API Key सेट नहीं है।"
    hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    models = []
    if os.getenv("GROQ_MODEL"):
        models.append(os.getenv("GROQ_MODEL"))
    else:
        try:
            mr = requests.get("https://api.groq.com/openai/v1/models", headers=hdrs, timeout=10)
            if mr.ok:
                ids = [m["id"] for m in mr.json().get("data", []) if m.get("id")]
                bad = ("whisper", "tts", "guard", "embed", "playai", "orpheus", "audio", "safeguard", "rerank")
                chat = [m for m in ids if not any(b in m.lower() for b in bad)]
                for pref in ("llama-4", "llama-3.3", "llama-3.1", "llama", "qwen", "gpt"):
                    for m in chat:
                        if pref in m.lower() and m not in models:
                            models.append(m)
                for m in chat:
                    if m not in models:
                        models.append(m)
        except Exception:
            pass
    if not models:
        models = ["llama-3.1-8b-instant"]

    last_err = ""
    for model_name in models[:5]:
        payload = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": "तुम Vajra AI हो—एक तेज़ Cybersecurity Threat Alert एजेंट। 4-5 छोटी लाइनों में सरल हिंदी में बताओ: 1) खतरे का स्तर (LOW/MEDIUM/HIGH), 2) सबसे बड़े 2-3 Red Flags।"},
                {"role": "user", "content": f"Domain: {domain}, Score: {score}/100, Data: {json.dumps(data, ensure_ascii=False)}"},
            ],
            "temperature": 0.2,
            "max_tokens": 300,
        }
        try:
            r = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=hdrs, json=payload, timeout=15)
            if r.ok:
                text = r.json()["choices"][0]["message"].get("content") or ""
                if text:
                    return text
            last_err = f"{model_name} ({r.status_code}): {r.text[:180]}"
        except Exception as e:
            last_err = str(e)
    return f"Vajra AI एरर: {last_err}"


def run_kavach_agent(domain: str, score: int, data: dict, alert: str) -> str:
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        return "Kavach AI की API Key सेट नहीं है।"
    prompt = f"तुम Kavach AI हो—एक सीनियर Cybersecurity Advisor। वेबसाइट: {domain} (Score: {score}/100)\nVajra AI अलर्ट: {alert}\nडेटा: {json.dumps(data, ensure_ascii=False)}\nसरल हिंदी में बताओ: 1) इन कमज़ोरियों से क्या नुकसान हो सकता है, 2) ठीक करने के स्टेप-बाय-स्टेप उपाय।"
    try:
        client = genai.Client(api_key=key)
        resp = client.models.generate_content(model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"), contents=prompt)
        return resp.text or "Kavach AI रिपोर्ट तैयार नहीं हो सकी।"
    except Exception as e:
        return f"Kavach AI एरर: {e}"


@app.get("/")
def home():
    return FileResponse("index.html")


@app.post("/api/scan")
def scan_website(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(status_code=400, detail="अनुमति वाला बॉक्स टिक करना ज़रूरी है।")
    domain = clean_domain(req.url)
    ip = verify_public_target(domain)
    ssl_res, hdr_res, dns_res = check_ssl(domain), check_headers(domain), check_email_dns(domain)
    score = calculate_score(ssl_res, hdr_res, dns_res)
    summary = {"domain": domain, "ip": ip, "ssl": ssl_res, "headers": hdr_res, "email_security": dns_res}
    watchman = run_vajra_agent(domain, score, summary)
    advisor = run_kavach_agent(domain, score, summary, watchman)
    return {"domain": domain, "score": score, "details": summary, "watchman_report": watchman, "advisor_report": advisor}
# END
