import ipaddress, json, os, re, socket, ssl
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse
import dns.exception, dns.resolver, requests
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from google import genai
from pydantic import BaseModel

app = FastAPI(title="AI Cyber Guard v3")
IST = timezone(timedelta(hours=5, minutes=30))
MULTI_TLDS = {
    "gov.in", "nic.in", "co.in", "org.in", "net.in", "ac.in", "edu.in", "res.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "gov.au",
    "co.jp", "com.br", "co.nz", "gov.bd", "gov.pk", "com.sg", "co.za",
}
KNOWN_CDNS = ("cloudflare", "cloudfront", "akamai", "fastly", "gws", "sffe", "vercel", "netlify", "render", "envoy")
VERSION_RE = re.compile(r"/\d+(\.\d+)+")


class ScanRequest(BaseModel):
    url: str
    authorized: bool


def clean_domain(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    domain = (urlparse(url).hostname or "").lower().strip(".")
    if not domain or "." not in domain or " " in domain:
        raise HTTPException(status_code=400, detail="सही वेबसाइट डोमेन डालें (जैसे example.com)")
    return domain


def get_org_domain(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    if ".".join(parts[-2:]) in MULTI_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_public_ips(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="डोमेन नहीं मिला या DNS रिज़ॉल्व नहीं हुआ।")
    ips = []
    for info in infos:
        ip = info[4][0]
        obj = ipaddress.ip_address(ip)
        if obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_link_local or obj.is_multicast or obj.is_unspecified:
            raise HTTPException(status_code=400, detail="प्राइवेट/लोकल/रिज़र्व्ड IP स्कैन करने की अनुमति नहीं है।")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise HTTPException(status_code=400, detail="डोमेन का पब्लिक IP नहीं मिला।")
    return ips


def txt_value(rdata) -> str:
    if hasattr(rdata, "strings"):
        return "".join(b.decode("utf-8", errors="ignore") for b in rdata.strings).strip()
    return str(rdata).strip().strip('"')


def lookup_records(res: dns.resolver.Resolver, name: str, rdtype: str) -> tuple[str, list[str]]:
    try:
        ans = res.resolve(name, rdtype)
        vals = [txt_value(r) if rdtype == "TXT" else str(r).strip() for r in ans]
        return "ok", vals
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "missing", []
    except (dns.resolver.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException) as e:
        return "error", [str(e)[:120]]


def check_dns(domain: str) -> dict:
    res = dns.resolver.Resolver()
    res.timeout = 3.0
    res.lifetime = 5.0
    org = get_org_domain(domain)

    mx_st, mx_vals = lookup_records(res, domain, "MX")
    spf_st, spf_vals = lookup_records(res, domain, "TXT")
    spfs = [t for t in spf_vals if re.match(r"^v=spf1(\s|$)", t, re.I)] if spf_st == "ok" else []

    if spf_st == "error":
        spf_info = {"status": "error", "evidence": f"DNS जांच त्रुटि: {spf_vals[0]}", "record": "", "count": 0}
    elif len(spfs) > 1:
        spf_info = {"status": "warn", "evidence": f"{len(spfs)} SPF रिकॉर्ड मिले (सिर्फ 1 होना चाहिए)", "record": spfs[0][:160], "count": len(spfs)}
    elif len(spfs) == 1:
        rec = spfs[0]
        low = rec.lower()
        if "+all" in low:
            spf_info = {"status": "fail", "evidence": f"असुरक्षित '+all' मिला: {rec[:150]}", "record": rec, "count": 1}
        elif "-all" in low or "~all" in low:
            spf_info = {"status": "pass", "evidence": rec[:160], "record": rec, "count": 1}
        else:
            spf_info = {"status": "warn", "evidence": f"स्पष्ट -all/~all नहीं: {rec[:150]}", "record": rec, "count": 1}
    else:
        has_mx = (mx_st == "ok" and len(mx_vals) > 0)
        if not has_mx and domain != org:
            spf_info = {"status": "info", "evidence": "SPF नहीं मिला (MX भी नहीं — संभवतः ईमेल के लिए उपयोग नहीं)", "record": "", "count": 0}
        else:
            spf_info = {"status": "fail", "evidence": "Not Present (कोई v=spf1 रिकॉर्ड नहीं मिला)", "record": "", "count": 0}

    # DMARC inherits from organizational domain (RFC 7489)
    dmarc_target = domain
    dm_st, dm_vals = lookup_records(res, f"_dmarc.{domain}", "TXT")
    dm_recs = [t for t in dm_vals if re.match(r"^v=DMARC1(\s*;|\s|$)", t, re.I)] if dm_st == "ok" else []
    inherited = False
    if dm_st == "missing" and org != domain:
        p_st, p_vals = lookup_records(res, f"_dmarc.{org}", "TXT")
        p_recs = [t for t in p_vals if re.match(r"^v=DMARC1(\s*;|\s|$)", t, re.I)] if p_st == "ok" else []
        if p_recs:
            dm_st, dm_recs, dmarc_target, inherited = "ok", p_recs, org, True
        elif p_st == "error":
            dm_st, dm_vals = "error", p_vals

    if dm_st == "error":
        dmarc_info = {"status": "error", "evidence": f"DNS जांच त्रुटि: {dm_vals[0]}", "policy": "", "inherited": False, "matched_domain": ""}
    elif dm_recs:
        rec = dm_recs[0]
        tags = {k.strip().lower(): v.strip().lower() for part in rec.split(";") if "=" in part for k, v in [part.split("=", 1)]}
        eff_pol = (tags.get("sp") or tags.get("p") or "") if inherited else tags.get("p", "")
        src_note = f" (_dmarc.{dmarc_target} से विरासत में मिला)" if inherited else f" (_dmarc.{dmarc_target})"
        if eff_pol in ("reject", "quarantine"):
            dmarc_info = {"status": "pass", "evidence": f"{rec[:140]}{src_note} | लागू पॉलिसी: {eff_pol}", "policy": eff_pol, "inherited": inherited, "matched_domain": dmarc_target}
        elif eff_pol == "none":
            dmarc_info = {"status": "warn", "evidence": f"{rec[:140]}{src_note} | केवल मॉनिटरिंग (p=none)", "policy": "none", "inherited": inherited, "matched_domain": dmarc_target}
        else:
            dmarc_info = {"status": "warn", "evidence": f"{rec[:140]}{src_note} | अस्पष्ट पॉलिसी", "policy": eff_pol, "inherited": inherited, "matched_domain": dmarc_target}
    else:
        checked = f"_dmarc.{domain}" + (f" व _dmarc.{org}" if org != domain else "")
        dmarc_info = {"status": "fail", "evidence": f"Not Present ({checked} पर नहीं मिला)", "policy": "", "inherited": False, "matched_domain": ""}

    return {
        "org_domain": org,
        "mx_status": mx_st,
        "mx_found": (mx_st == "ok" and len(mx_vals) > 0),
        "mx_evidence": ", ".join(mx_vals[:3]) if mx_st == "ok" and mx_vals else ("कोई MX रिकॉर्ड नहीं" if mx_st == "missing" else f"त्रुटि: {mx_vals[0] if mx_vals else 'DNS'}"),
        "spf": spf_info,
        "dmarc": dmarc_info,
    }


def check_ssl(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=7) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "Unknown"
                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                issuer_d = dict(x[0] for x in cert.get("issuer", []))
                issuer = issuer_d.get("organizationName") or issuer_d.get("commonName") or "Unknown"
                if days < 0:
                    st = "fail"
                elif days < 14 or proto not in ("TLSv1.2", "TLSv1.3"):
                    st = "warn"
                else:
                    st = "pass"
                return {
                    "status": st,
                    "valid": days >= 0,
                    "days_left": days,
                    "protocol": proto,
                    "issuer": issuer,
                    "expiry_date": exp.strftime("%d %b %Y"),
                    "evidence": f"{proto} | {days} दिन शेष ({exp.strftime('%d %b %Y')} तक) | Issuer: {issuer}",
                }
    except ssl.SSLCertVerificationError as e:
        return {"status": "fail", "valid": False, "evidence": f"सर्टिफिकेट वेरिफिकेशन फेल: {getattr(e, 'reason', str(e))}"}
    except Exception as e:
        return {"status": "error", "valid": None, "evidence": f"SSL कनेक्शन पूरा नहीं हुआ: {str(e)[:120]}"}


def detect_block(status_code: int, headers: dict, body_sample: str) -> str | None:
    low_b = body_sample.lower()
    low_s = str(headers.get("Server", "")).lower()
    if status_code == 401:
        return "HTTP 401 (लॉगिन/अनुमति आवश्यक)"
    if status_code == 429:
        return "HTTP 429 (Rate Limit — रिक्वेस्ट लिमिट पार)"
    if status_code == 406:
        return "HTTP 406 (ऑटोमैटिक क्लाइंट अस्वीकृत)"
    if status_code == 403:
        hints = [n for n in ("cloudfront", "cloudflare", "akamai", "imperva", "sucuri", "fastly", "incapsula") if n in low_s or n in low_b]
        if any(k in low_b for k in ("access denied", "request blocked", "captcha", "just a moment", "attention required", "forbidden")):
            hints.append("WAF/Bot Protection")
        tag = ", ".join(dict.fromkeys(hints)) or "फ़ायरवॉल/सर्वर द्वारा ब्लॉक"
        return f"HTTP 403 Forbidden ({tag})"
    if status_code == 503 and any(k in low_b for k in ("cloudflare", "checking your browser", "captcha", "attention required", "ddos")):
        return "HTTP 503 (बॉट चैलेंज / सुरक्षा जांच पेज)"
    return None


def inspect_cookies(resp) -> list[dict]:
    raw_list = []
    try:
        hdrs = getattr(resp.raw, "headers", None)
        if hdrs and hasattr(hdrs, "getlist"):
            raw_list = hdrs.getlist("Set-Cookie")
    except Exception:
        pass
    if not raw_list and resp.headers.get("Set-Cookie"):
        raw_list = [resp.headers["Set-Cookie"]]
    out = []
    for c in raw_list[:8]:
        parts = [p.strip() for p in c.split(";")]
        name = parts[0].split("=", 1)[0].strip() if "=" in parts[0] else "cookie"
        attrs = " ".join(parts[1:]).lower()
        out.append({"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs, "samesite": "samesite=" in attrs})
    return out


def fetch_http_evidence(domain: str) -> dict:
    req_hdrs = {"User-Agent": "AICyberGuard-PassiveAudit/3.0", "Accept": "text/html,application/xhtml+xml"}
    http_redir = {"status": "info", "evidence": "जांच नहीं हो सकी"}
    try:
        rr = requests.get(f"http://{domain}", headers=req_hdrs, timeout=6, allow_redirects=False)
        loc = rr.headers.get("Location", "")
        target = urljoin(f"http://{domain}", loc) if loc else ""
        if rr.status_code in (301, 302, 303, 307, 308) and target.lower().startswith("https://"):
            http_redir = {"status": "pass", "evidence": f"HTTP {rr.status_code} → {target[:100]}"}
        elif rr.status_code == 200:
            http_redir = {"status": "fail", "evidence": "HTTP 200 मिला (HTTPS पर जबरन रीडायरेक्ट नहीं हुआ)"}
        else:
            http_redir = {"status": "info", "evidence": f"HTTP {rr.status_code}" + (f" → {target[:80]}" if target else "")}
    except Exception as e:
        http_redir = {"status": "info", "evidence": f"Port 80 उपलब्ध नहीं/टाइमआउट ({str(e)[:60]})"}

    cur_url = f"https://{domain}"
    hops = []
    resp = None
    for _ in range(5):
        host = (urlparse(cur_url).hostname or "").lower().strip(".")
        if host:
            resolve_public_ips(host)
        try:
            resp = requests.get(cur_url, headers=req_hdrs, timeout=10, allow_redirects=False)
        except requests.exceptions.SSLError as e:
            return {"status": "error", "reason": f"HTTPS SSL त्रुटि: {str(e)[:120]}", "http_redirect": http_redir, "hops": hops}
        except Exception as e:
            return {"status": "error", "reason": f"कनेक्शन/टाइमआउट त्रुटि: {str(e)[:120]}", "http_redirect": http_redir, "hops": hops}
        hops.append({"url": cur_url, "code": resp.status_code})
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
            nxt = urljoin(cur_url, resp.headers["Location"])
            if urlparse(nxt).scheme not in ("http", "https"):
                break
            cur_url = nxt
            continue
        break

    if resp is None:
        return {"status": "error", "reason": "सर्वर से जवाब नहीं मिला।", "http_redirect": http_redir, "hops": hops}

    body_sample = ""
    try:
        body_sample = resp.text[:4000]
    except Exception:
        pass
    blocked = detect_block(resp.status_code, resp.headers, body_sample)
    if blocked:
        return {
            "status": "blocked",
            "status_code": resp.status_code,
            "final_url": cur_url,
            "reason": blocked,
            "server": resp.headers.get("Server", ""),
            "http_redirect": http_redir,
            "hops": hops,
        }
    if resp.status_code >= 500:
        return {
            "status": "error",
            "status_code": resp.status_code,
            "final_url": cur_url,
            "reason": f"सर्वर त्रुटि (HTTP {resp.status_code}) — अस्थायी आउटेज हो सकता है।",
            "http_redirect": http_redir,
            "hops": hops,
        }

    h = resp.headers
    return {
        "status": "ok",
        "status_code": resp.status_code,
        "final_url": cur_url,
        "http_redirect": http_redir,
        "hops": hops,
        "headers": {
            "hsts": h.get("Strict-Transport-Security", ""),
            "csp": h.get("Content-Security-Policy", ""),
            "xfo": h.get("X-Frame-Options", ""),
            "xcto": h.get("X-Content-Type-Options", ""),
            "referrer": h.get("Referrer-Policy", ""),
            "permissions": h.get("Permissions-Policy", ""),
            "server": h.get("Server", ""),
            "powered_by": h.get("X-Powered-By", ""),
        },
        "cookies": inspect_cookies(resp),
    }


def evaluate_checks(ssl_res: dict, hdr_res: dict, dns_res: dict) -> tuple[bool, int | None, int, int, str, list[dict]]:
    checks = []

    def add(name, cat, status, earned, max_pts, evidence):
        checks.append({"name": name, "category": cat, "status": status, "earned": earned, "max_pts": max_pts, "evidence": evidence})

    # SSL
    s_st = ssl_res["status"]
    s_pts = 25 if s_st == "pass" else (15 if s_st == "warn" else 0)
    add("SSL / TLS सर्टिफिकेट", "Encryption", s_st, s_pts, 25 if s_st != "error" else 0, ssl_res["evidence"])

    http_ok = hdr_res["status"] == "ok"
    if not http_ok:
        add("HTTP सुरक्षा हेडर जांच", "Headers", hdr_res["status"], 0, 0, f"{hdr_res.get('reason', 'अधूरा')} (नोट: गलत स्कोर रोकने के लिए हेडर अंक नहीं काटे गए)")
    else:
        hd = hdr_res["headers"]
        hr = hdr_res["http_redirect"]
        add("HTTP → HTTPS रीडायरेक्ट", "Encryption", hr["status"], 10 if hr["status"] == "pass" else 0, 10 if hr["status"] in ("pass", "fail") else 0, hr["evidence"])

        # HSTS
        hsts = hd["hsts"]
        if not hsts:
            add("Strict-Transport-Security (HSTS)", "Headers", "fail", 0, 15, "Not Present")
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age >= 15552000:
                add("Strict-Transport-Security (HSTS)", "Headers", "pass", 15, 15, hsts[:150])
            else:
                add("Strict-Transport-Security (HSTS)", "Headers", "warn", 8, 15, f"{hsts[:140]} (max-age 180 दिन से कम)")

        # CSP
        csp = hd["csp"]
        has_fa = "frame-ancestors" in csp.lower() if csp else False
        if not csp:
            add("Content-Security-Policy (CSP)", "Headers", "fail", 0, 15, "Not Present")
        elif "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
            add("Content-Security-Policy (CSP)", "Headers", "warn", 10, 15, f"{csp[:130]} (unsafe-inline/eval मौजूद)")
        else:
            add("Content-Security-Policy (CSP)", "Headers", "pass", 15, 15, csp[:150])

        # Clickjacking (XFO or CSP frame-ancestors)
        xfo = hd["xfo"].strip()
        if xfo.upper() in ("DENY", "SAMEORIGIN"):
            add("Clickjacking सुरक्षा (X-Frame-Options)", "Headers", "pass", 10, 10, f"X-Frame-Options: {xfo}")
        elif has_fa:
            add("Clickjacking सुरक्षा (CSP frame-ancestors)", "Headers", "pass", 10, 10, "CSP में frame-ancestors सक्रिय")
        elif xfo:
            add("Clickjacking सुरक्षा (X-Frame-Options)", "Headers", "warn", 5, 10, f"असामान्य मान: {xfo}")
        else:
            add("Clickjacking सुरक्षा (X-Frame-Options)", "Headers", "fail", 0, 10, "Not Present")

        # XCTO
        xcto = hd["xcto"].strip()
        if xcto.lower() == "nosniff":
            add("X-Content-Type-Options", "Headers", "pass", 5, 5, "nosniff")
        elif xcto:
            add("X-Content-Type-Options", "Headers", "warn", 2, 5, f"असामान्य मान: {xcto}")
        else:
            add("X-Content-Type-Options", "Headers", "fail", 0, 5, "Not Present")

        # Referrer-Policy
        rp = hd["referrer"].strip()
        add("Referrer-Policy", "Headers", "pass" if rp else "fail", 5 if rp else 0, 5, rp if rp else "Not Present")

        # Informational checks (no false penalties)
        pp = hd["permissions"].strip()
        add("Permissions-Policy", "Info", "pass" if pp else "info", 0, 0, pp[:120] if pp else "Not Present (वैकल्पिक हार्डनिंग)")

        srv = hd["server"].strip()
        if not srv:
            add("Server हेडर", "Info", "pass", 0, 0, "Hidden")
        elif VERSION_RE.search(srv):
            add("Server हेडर", "Info", "warn", 0, 0, f"{srv} (वर्ज़न नंबर दिख रहा है)")
        elif any(c in srv.lower() for c in KNOWN_CDNS):
            add("Server हेडर", "Info", "info", 0, 0, f"{srv} (सामान्य CDN/प्रॉक्सी पहचान — कमज़ोरी नहीं)")
        else:
            add("Server हेडर", "Info", "info", 0, 0, f"{srv} (वर्ज़न नंबर नहीं दिख रहा)")

        pb = hd["powered_by"].strip()
        add("X-Powered-By", "Info", "warn" if pb else "pass", 0, 0, f"{pb} (हटाना बेहतर)" if pb else "Hidden")

        ck = hdr_res.get("cookies", [])
        if ck:
            missing_flags = [f"{c['name']} ({','.join([k for k in ('Secure','HttpOnly','SameSite') if not c[k.lower()]])})" for c in ck if not (c["secure"] and c["httponly"] and c["samesite"])]
            if missing_flags:
                add("Cookie फ्लैग्स (अवलोकन)", "Info", "warn", 0, 0, "कमी: " + "; ".join(missing_flags[:4]))
            else:
                add("Cookie फ्लैग्स (अवलोकन)", "Info", "pass", 0, 0, f"{len(ck)} कुकीज़ पर Secure/HttpOnly/SameSite मौजूद")

    # DNS
    add("MX रिकॉर्ड (ईमेल रिसीविंग)", "Email DNS", "info", 0, 0, dns_res["mx_evidence"])

    spf = dns_res["spf"]
    spf_max = 5 if spf["status"] in ("pass", "warn", "fail") else 0
    spf_pts = 5 if spf["status"] == "pass" else (3 if spf["status"] == "warn" else 0)
    add("SPF रिकॉर्ड (Email Spoofing)", "Email DNS", spf["status"], spf_pts, spf_max, spf["evidence"])

    dm = dns_res["dmarc"]
    dm_max = 10 if dm["status"] in ("pass", "warn", "fail") else 0
    dm_pts = 10 if dm["status"] == "pass" else (5 if dm["status"] == "warn" else 0)
    add("DMARC रिकॉर्ड (Phishing)", "Email DNS", dm["status"], dm_pts, dm_max, dm["evidence"])

    earned = sum(c["earned"] for c in checks if c["max_pts"] > 0 and c["status"] in ("pass", "warn", "fail"))
    applicable = sum(c["max_pts"] for c in checks if c["max_pts"] > 0 and c["status"] in ("pass", "warn", "fail"))

    if not http_ok or applicable == 0:
        return False, None, earned, applicable, "UNVERIFIED (स्कैन अधूरा — मैन्युअल जांच ज़रूरी)", checks
    score = round((earned / applicable) * 100)
    risk = "LOW" if score >= 80 else ("MEDIUM" if score >= 50 else "HIGH")
    return True, score, earned, applicable, risk, checks


def build_verified_fixes(domain: str, checks: list[dict], dns_res: dict) -> list[dict]:
    by_name = {c["name"]: c for c in checks}
    fixes = []
    if by_name.get("Strict-Transport-Security (HSTS)", {}).get("status") in ("fail", "warn"):
        fixes.append({
            "title": "HSTS (Strict-Transport-Security)",
            "note": "पहले पुष्टि करें कि सभी सबडोमेन HTTPS पर चलते हैं, तभी includeSubDomains जोड़ें।",
            "snippet": "# Nginx:\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n\n# Apache (.htaccess):\nHeader always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
        })
    if by_name.get("Content-Security-Policy (CSP)", {}).get("status") in ("fail", "warn"):
        fixes.append({
            "title": "Content-Security-Policy (CSP)",
            "note": "लाइव साइट न टूटे इसलिए पहले Report-Only मोड में टेस्ट करें, फिर लागू करें।",
            "snippet": "# Nginx (टेस्ट मोड):\nadd_header Content-Security-Policy-Report-Only \"default-src 'self';\" always;\n\n# Apache (.htaccess):\nHeader always set Content-Security-Policy-Report-Only \"default-src 'self';\"",
        })
    if by_name.get("Clickjacking सुरक्षा (X-Frame-Options)", {}).get("status") in ("fail", "warn"):
        fixes.append({
            "title": "Clickjacking सुरक्षा (X-Frame-Options)",
            "note": "अगर किसी दूसरी साइट पर iframe की अनुमति नहीं है तो DENY या SAMEORIGIN उपयोग करें।",
            "snippet": "# Nginx:\nadd_header X-Frame-Options \"SAMEORIGIN\" always;\n\n# Apache (.htaccess):\nHeader always set X-Frame-Options \"SAMEORIGIN\"",
        })
    if by_name.get("X-Content-Type-Options", {}).get("status") in ("fail", "warn"):
        fixes.append({
            "title": "X-Content-Type-Options",
            "note": "ब्राउज़र को गलत MIME-type चलाने से रोकता है।",
            "snippet": "# Nginx:\nadd_header X-Content-Type-Options \"nosniff\" always;\n\n# Apache (.htaccess):\nHeader always set X-Content-Type-Options \"nosniff\"",
        })
    if by_name.get("Referrer-Policy", {}).get("status") == "fail":
        fixes.append({
            "title": "Referrer-Policy",
            "note": "बाहरी साइटों पर पूरा URL लीक होने से बचाता है।",
            "snippet": "# Nginx:\nadd_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\n# Apache (.htaccess):\nHeader always set Referrer-Policy \"strict-origin-when-cross-origin\"",
        })
    if by_name.get("SPF रिकॉर्ड (Email Spoofing)", {}).get("status") in ("fail", "warn"):
        fixes.append({
            "title": "SPF रिकॉर्ड (DNS TXT)",
            "note": "अंदाज़े से Google या किसी प्रदाता का include न जोड़ें। पहले अपने असली मेल सर्वर/प्रदाता (NIC, Microsoft 365, Zoho, Google आदि) से अधिकृत TXT मान लेकर ही केवल 1 SPF रिकॉर्ड जोड़ें।",
            "snippet": f"Host: {domain}\nType: TXT\nValue: \"v=spf1 <अपना_अधिकृत_मेल_सर्वर> ~all\"",
        })
    if by_name.get("DMARC रिकॉर्ड (Phishing)", {}).get("status") in ("fail", "warn"):
        org = dns_res["org_domain"]
        fixes.append({
            "title": "DMARC रिकॉर्ड (DNS TXT)",
            "note": "पहले p=none से रिपोर्ट मॉनिटर करें; सही मेल प्रमाणित होने के बाद p=quarantine या p=reject पर जाएं।",
            "snippet": f"Host: _dmarc.{org}\nType: TXT\nValue: \"v=DMARC1; p=none; rua=mailto:dmarc-reports@{org}\"",
        })
    srv_chk = by_name.get("Server हेडर", {})
    if srv_chk.get("status") == "warn":
        fixes.append({
            "title": "Server वर्ज़न नंबर छिपाएं",
            "note": "सिर्फ वर्ज़न नंबर हटाएं (CDN पहचान जैसे Cloudflare/CloudFront को हटाना ज़रूरी या मुफ्त प्लान पर संभव नहीं होता)।",
            "snippet": "# Nginx:\nserver_tokens off;\n\n# Apache:\nServerTokens Prod\nServerSignature Off",
        })
    if by_name.get("X-Powered-By", {}).get("status") == "warn":
        fixes.append({
            "title": "X-Powered-By हटाएं",
            "note": "बैकएंड टेक्नोलॉजी की जानकारी छिपाएं।",
            "snippet": "# PHP (php.ini): expose_php = Off\n# Express.js: app.disable('x-powered-by');\n# Apache: Header always unset X-Powered-By",
        })
    return fixes


def run_vajra_agent(payload_data: dict) -> str:
    key = os.getenv("GROQ_API_KEY")
    if not key:
        return "Vajra AI अभी उपलब्ध नहीं है (API Key सेट नहीं)।"
    hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    models = [os.getenv("GROQ_MODEL")] if os.getenv("GROQ_MODEL") else []
    if not models:
        try:
            mr = requests.get("https://api.groq.com/openai/v1/models", headers=hdrs, timeout=10)
            if mr.ok:
                ids = [m["id"] for m in mr.json().get("data", []) if m.get("id")]
                bad = ("whisper", "tts", "guard", "embed", "playai", "orpheus", "audio", "safeguard", "rerank")
                chat = [m for m in ids if not any(b in m.lower() for b in bad)]
                for pref in ("llama-4", "llama-3.3", "llama-3.1", "llama", "qwen", "gpt"):
                    models.extend(m for m in chat if pref in m.lower() and m not in models)
                models.extend(m for m in chat if m not in models)
        except Exception:
            pass
    if not models:
        models = ["llama-3.1-8b-instant"]

    sys_msg = (
        "तुम Vajra AI हो—तथ्य-आधारित साइबर सुरक्षा सारांश एजेंट। "
        "सख़्त नियम: केवल नीचे दिए सत्यापित JSON डेटा पर बात करो। कोई भी नया खतरा, समय-सीमा (जैसे 24-48 घंटे), "
        "या प्रदाता नाम (जैसे _spf.google.com) मत बनाओ। यदि scan_complete=false है तो स्पष्ट लिखो कि HTTP स्कैन "
        "ब्लॉक/अधूरा है इसलिए स्कोर जारी नहीं किया गया। Cloudflare/CloudFront जैसे CDN को कमज़ोरी मत बताओ। "
        "सरल हिंदी में केवल 4 छोटी बुलेट लाइनों में सारांश लिखो।"
    )
    last_err = ""
    for model_name in models[:5]:
        body = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": sys_msg},
                {"role": "user", "content": json.dumps(payload_data, ensure_ascii=False)},
            ],
            "temperature": 0.1,
            "max_tokens": 300,
        }
        try:
            r = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=hdrs, json=body, timeout=15)
            if r.ok:
                txt = r.json()["choices"][0]["message"].get("content") or ""
                if txt:
                    return txt
            last_err = f"{model_name} ({r.status_code})"
        except Exception as e:
            last_err = str(e)[:100]
    return f"Vajra AI अस्थायी रूप से अनुपलब्ध ({last_err})। ऊपर दी गई प्रमाणित तालिका देखें।"


def run_kavach_agent(payload_data: dict, vajra_text: str) -> str:
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        return "Kavach AI अभी उपलब्ध नहीं है (API Key सेट नहीं)।"
    prompt = f"""
तुम Kavach AI हो—एक ईमानदार और तथ्य-आधारित साइबर सुरक्षा व्याख्याकार।
सख़्त नियम:
1. केवल नीचे दिए गए प्रमाणित JSON डेटा और Vajra AI सारांश का ही उपयोग करो।
2. कोई भी अनुमानित समय-सीमा (जैसे "24-48 घंटे में अनिवार्य"), नकली खतरा, या बिना पुष्टि वाला मेल प्रोवाइडर (_spf.google.com आदि) बिल्कुल न लिखो।
3. यदि scan_complete=false है, तो केवल इतना समझाओ कि स्कैन क्यों अधूरा रहा, कौन सी SSL/DNS जांच पूरी हुई, और वेबसाइट के मालिक द्वारा मैन्युअल जांच क्यों ज़रूरी है।
4. Cloudflare/CloudFront जैसे सामान्य CDN नामों को कमज़ोरी मत बताओ।
5. Apache (.htaccess) और Nginx के कोड कभी आपस में मत मिलाओ; तकनीकी कोड ऊपर सत्यापित सेक्शन में पहले से दिया गया है, इसलिए तुम केवल सरल हिंदी में नुकसान और सही प्राथमिकता (Priority) समझाओ।

सत्यापित डेटा:
{json.dumps(payload_data, ensure_ascii=False)}

Vajra AI सारांश:
{vajra_text}
"""
    try:
        client = genai.Client(api_key=key)
        resp = client.models.generate_content(model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"), contents=prompt)
        return resp.text or "Kavach AI रिपोर्ट तैयार नहीं हो सकी।"
    except Exception as e:
        return f"Kavach AI अस्थायी रूप से अनुपलब्ध ({str(e)[:100]})। ऊपर दी गई प्रमाणित तालिका और सुधार गाइड देखें।"


@app.get("/")
def home():
    return FileResponse("index.html")


@app.post("/api/scan")
def scan_website(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(status_code=400, detail="स्कैन शुरू करने से पहले अनुमति वाला बॉक्स टिक करना ज़रूरी है।")

    domain = clean_domain(req.url)
    ips = resolve_public_ips(domain)
    ssl_res = check_ssl(domain)
    dns_res = check_dns(domain)
    hdr_res = fetch_http_evidence(domain)
    complete, score, earned, applicable, risk, checks = evaluate_checks(ssl_res, hdr_res, dns_res)
    fixes = build_verified_fixes(domain, checks, dns_res)
    timestamp = datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST")

    verified_payload = {
        "domain": domain,
        "org_domain": dns_res["org_domain"],
        "ips": ips[:3],
        "timestamp": timestamp,
        "scan_complete": complete,
        "score": score,
        "earned": earned,
        "applicable_max": applicable,
        "risk_level": risk,
        "http_status": hdr_res.get("status_code"),
        "block_or_error_reason": hdr_res.get("reason", ""),
        "checks": checks,
    }
    vajra = run_vajra_agent(verified_payload)
    kavach = run_kavach_agent(verified_payload, vajra)

    return {
        **verified_payload,
        "final_url": hdr_res.get("final_url", f"https://{domain}"),
        "verified_fixes": fixes,
        "watchman_report": vajra,
        "advisor_report": kavach,
    }
# END
