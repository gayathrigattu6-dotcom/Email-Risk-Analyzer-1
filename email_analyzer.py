#!/usr/bin/env python3
"""
Email Risk Analyzer
A defensive, offline tool that reviews a saved .eml message for common
phishing indicators. It does not connect to mail servers or open links.

Usage:
    python email_analyzer.py sample_email.eml
    python email_analyzer.py sample_email.eml --report audit_report.txt
"""

import argparse
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse
from difflib import SequenceMatcher


URGENT_TERMS = (
    "urgent", "immediately", "act now", "verify your account",
    "account suspended", "password expires", "payment failed",
    "unusual activity", "limited time", "within 24 hours",
)

TRUSTED_BRANDS = (
    "google", "microsoft", "apple", "amazon", "paypal",
    "netflix", "bank", "sbi", "icici", "hdfc",
)


class LinkExtractor(HTMLParser):
    """Collect href targets from HTML without visiting them."""
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("a", "area"):
            for key, value in attrs:
                if key.lower() == "href" and value:
                    self.links.append(value.strip())


def get_body(message):
    """Return readable text and HTML-derived link targets."""
    text_parts, html_parts = [], []
    if message.is_multipart():
        parts = message.walk()
    else:
        parts = [message]

    for part in parts:
        if part.get_content_maintype() == "multipart":
            continue
        content_type = part.get_content_type()
        try:
            payload = part.get_content()
        except Exception:
            payload = ""
        if not isinstance(payload, str):
            continue
        if content_type == "text/plain":
            text_parts.append(payload)
        elif content_type == "text/html":
            html_parts.append(payload)

    html_links = []
    for html in html_parts:
        parser = LinkExtractor()
        try:
            parser.feed(html)
            html_links.extend(parser.links)
        except Exception:
            pass
        # Keep visible HTML text available for keyword scanning.
        text_parts.append(re.sub(r"<[^>]+>", " ", html))

    return "\n".join(text_parts), html_links


def extract_urls(text, html_links):
    pattern = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
    found = pattern.findall(text) + html_links
    cleaned = []
    for item in found:
        item = item.rstrip(".,;:!?)\u201d\u2019")
        if item and item not in cleaned:
            cleaned.append(item)
    return cleaned


def domain_from_address(address):
    match = re.search(r"@([A-Za-z0-9.-]+)", address or "")
    return match.group(1).lower().strip(".") if match else ""


def looks_like_brand_impersonation(domain):
    """Conservative heuristic; flags resemblance, not proof of fraud."""
    normalized = domain.lower().replace("-", "").replace(".", "")
    for brand in TRUSTED_BRANDS:
        if brand in normalized and not domain.endswith(brand + ".com"):
            return True
        if SequenceMatcher(None, normalized, brand).ratio() >= 0.78 and normalized != brand:
            return True
    return False


def analyze_email(path):
    raw = Path(path).read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(raw)

    sender = str(message.get("From", ""))
    reply_to = str(message.get("Reply-To", ""))
    return_path = str(message.get("Return-Path", ""))
    subject = str(message.get("Subject", "(no subject)"))

    auth_headers = message.get_all("Authentication-Results", [])
    auth_text = " ".join(str(item).lower() for item in auth_headers)
    spf_status = "pass" if re.search(r"\bspf\s*=\s*pass\b", auth_text) else (
        "fail" if re.search(r"\bspf\s*=\s*fail\b", auth_text) else "not found/unknown")
    dkim_status = "pass" if re.search(r"\bdkim\s*=\s*pass\b", auth_text) else (
        "fail" if re.search(r"\bdkim\s*=\s*fail\b", auth_text) else "not found/unknown")

    body, html_links = get_body(message)
    urls = extract_urls(body, html_links)
    combined = (subject + "\n" + body).lower()

    findings = []
    score = 0

    # Authentication checks are meaningful only when the header is present.
    if spf_status == "fail":
        score += 25
        findings.append("SPF authentication reports FAIL (+25).")
    elif spf_status == "not found/unknown":
        findings.append("SPF result is missing or unknown; verify with the mail provider.")

    if dkim_status == "fail":
        score += 25
        findings.append("DKIM authentication reports FAIL (+25).")
    elif dkim_status == "not found/unknown":
        findings.append("DKIM result is missing or unknown; this alone does not prove phishing.")

    from_domain = domain_from_address(sender)
    return_domain = domain_from_address(return_path)
    reply_domain = domain_from_address(reply_to)

    if from_domain and return_domain and from_domain != return_domain:
        score += 15
        findings.append("From and Return-Path domains differ (+15); this can be legitimate but merits review.")
    if from_domain and reply_domain and from_domain != reply_domain:
        score += 15
        findings.append("From and Reply-To domains differ (+15); verify the reply destination.")

    received = message.get_all("Received", [])
    if not received:
        findings.append("No Received header found in the supplied message.")

    matched_terms = [term for term in URGENT_TERMS if term in combined]
    if matched_terms:
        score += min(20, 5 * len(matched_terms))
        findings.append("Urgent or pressure language detected (+{}): {}.".format(
            min(20, 5 * len(matched_terms)), ", ".join(matched_terms)))

    suspicious_links = []
    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https":
            suspicious_links.append((url, "not HTTPS"))
        elif "@" in parsed.netloc:
            suspicious_links.append((url, "contains user-info in URL"))
        elif looks_like_brand_impersonation(host):
            suspicious_links.append((url, "possible brand-like domain"))
    if suspicious_links:
        score += min(30, 10 * len(suspicious_links))
        findings.append("Potentially suspicious link(s) detected (+{}).".format(
            min(30, 10 * len(suspicious_links))))

    score = min(score, 100)
    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "subject": subject, "from": sender, "reply_to": reply_to or "(not provided)",
        "return_path": return_path or "(not provided)", "spf": spf_status,
        "dkim": dkim_status, "received_count": len(received), "urls": urls,
        "suspicious_links": suspicious_links, "findings": findings,
        "score": score, "level": level,
    }


def make_report(result):
    lines = [
        "EMAIL SECURITY AUDIT",
        "=" * 60,
        "Subject: " + result["subject"],
        "From: " + result["from"],
        "Reply-To: " + result["reply_to"],
        "Return-Path: " + result["return_path"],
        "",
        "HEADER REVIEW",
        "SPF: " + result["spf"],
        "DKIM: " + result["dkim"],
        "Received header count: " + str(result["received_count"]),
        "",
        "LINK REVIEW",
    ]
    if result["urls"]:
        lines.extend(" - " + url for url in result["urls"])
    else:
        lines.append("No URLs detected.")
    if result["suspicious_links"]:
        lines.append("Potential concerns:")
        lines.extend(" - {} ({})".format(url, reason)
                     for url, reason in result["suspicious_links"])
    lines.extend(["", "FINDINGS"])
    lines.extend(" - " + item for item in result["findings"])
    if not result["findings"]:
        lines.append(" - No indicators were identified by these basic checks.")
    lines.extend([
        "",
        "RISK SCORE: {}/100".format(result["score"]),
        "RISK LEVEL: {}".format(result["level"]),
        "",
        "RECOMMENDATION",
        "Treat this score as a screening aid, not a final verdict. Do not click",
        "unexpected links or provide credentials. Confirm unusual requests using",
        "a trusted contact method. Missing SPF/DKIM data is not proof of fraud.",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Offline email phishing indicator scanner")
    parser.add_argument("email_file", help="Path to a saved .eml file")
    parser.add_argument("--report", help="Optional path to save a text audit report")
    args = parser.parse_args()

    try:
        result = analyze_email(args.email_file)
    except (OSError, ValueError) as exc:
        parser.error("Could not read or parse email: {}".format(exc))

    report = make_report(result)
    print(report)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
        print("\nReport saved to: {}".format(args.report))


if __name__ == "__main__":
    main()
