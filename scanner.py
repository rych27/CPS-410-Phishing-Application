"""Extract fields from a saved email and optionally score phishing risk offline."""
import argparse
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

URL = re.compile(r"""(?:https?://|www\.)[^\s<>"']+""", re.I)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly"}


class EmailHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.text = []
        self.hidden = None

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.hidden = tag
        self.links.extend(value for name, value in attrs if name == "href" and value)

    def handle_endtag(self, tag):
        if tag == self.hidden:
            self.hidden = None

    def handle_data(self, data):
        if self.hidden is None:
            self.text.append(data)


def extract(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    bodies, links = [], []

    def visit(part):
        if part.get_content_disposition() == "attachment" or part.get_filename():
            return
        kind = part.get_content_type()
        if part.get_content_maintype() == "multipart":
            for child in part.iter_parts():
                visit(child)
        elif kind in {"text/plain", "text/html"}:
            raw_body = part.get_payload(decode=True) or b""
            try:
                body = raw_body.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                body = raw_body.decode("utf-8", "replace")
            if kind == "text/html":
                parser = EmailHTML()
                parser.feed(body)
                links.extend(parser.links)
                body = " ".join(parser.text)
            bodies.append(body)
            links.extend(url.rstrip(".,;!?)]") for url in URL.findall(body))

    visit(msg)
    return {
        "sender": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "authentication_results": [str(value) for value in msg.get_all("Authentication-Results", [])],
        "body": "\n\n".join(dict.fromkeys(bodies)),
        "links": list(dict.fromkeys(links)),
    }


def normalize_host(host):
    return host.rstrip(".").encode("idna").decode("ascii").lower()


def host_for(link):
    try:
        url = "https://" + link if link.lower().startswith("www.") else link
        return normalize_host(urlsplit(url).hostname or "")
    except (ValueError, UnicodeError):
        return ""


def domain_for(address):
    try:
        return normalize_host(parseaddr(address)[1].rpartition("@")[2])
    except UnicodeError:
        return ""


# Engineering weights for transparent triage. They are not calibrated probabilities.
TEXT_RULES = (
    (r"\b(urgent|immediately|final warning|within 24 hours|account (?:will be )?(?:suspended|closed))\b",
     15, "Urgency or account-threat language"),
    (r"\b(?:enter|confirm|verify|provide|send|share|update)\b.{0,70}\b(?:password|login credentials|verification code|one.time (?:code|password))\b",
     35, "Request involving credentials or a verification code"),
    (r"\b(?:pay|transfer|wire|send|purchase|buy)\b.{0,70}\b(?:money|funds|payment|gift cards?|bitcoin|crypto(?:currency)?)\b",
     35, "Request involving payment or transfer of value"),
    (r"\b(?:enter|confirm|verify|provide|send|share|update)\b.{0,70}\b(?:social security|ssn|credit card|bank account|date of birth)\b",
     30, "Request involving sensitive personal or financial data"),
)
SIGNAL_WEIGHTS = {
    "Known URL shortener": 20,
    "Internationalized domain encoded in Punycode": 15,
    "From and Reply-To domains differ": 10,
}


def rule_assessment(mail, signals, malicious_match):
    score = 81 if malicious_match else 0
    indicators = [f"Local malicious-domain list match (+81 minimum)"
                  ] if malicious_match else []
    for signal in signals:
        weight = SIGNAL_WEIGHTS.get(signal)
        if weight:
            score += weight
            indicators.append(f"{signal} (+{weight})")
    text = " ".join((mail["subject"] + " " + mail["body"]).split())
    for pattern, weight, reason in TEXT_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            score += weight
            indicators.append(f"{reason} (+{weight})")

    url_signals = set()
    for link in mail["links"]:
        try:
            parsed = urlsplit("https://" + link if link.lower().startswith("www.") else link)
            host = parsed.hostname
            if parsed.scheme.lower() not in {"http", "https"} or not host:
                continue
            if parsed.username is not None:
                url_signals.add(("URL contains user information before the host", 20))
            if parsed.scheme.lower() == "http":
                url_signals.add(("Unencrypted HTTP link", 10))
            try:
                ipaddress.ip_address(host)
                url_signals.add(("URL uses an IP address as its host", 20))
            except ValueError:
                pass
        except ValueError:
            continue
    for reason, weight in sorted(url_signals):
        score += weight
        indicators.append(f"{reason} (+{weight})")
    return min(score, 100), indicators


def analyze_rules(mail, denylist):
    domains = {domain_for(mail["sender"]), domain_for(mail["reply_to"])}
    domains.update(host_for(url) for url in mail["links"])
    matches = set()
    for domain in domains - {""}:
        parts = domain.split(".")
        matches.update(".".join(parts[i:]) for i in range(len(parts))
                       if ".".join(parts[i:]) in denylist)
    signals = [f"Local malicious-domain list match ({domain})" for domain in sorted(matches)]
    if domains & SHORTENERS:
        signals.append("Known URL shortener")
    if any(domain.startswith("xn--") or ".xn--" in domain for domain in domains):
        signals.append("Internationalized domain encoded in Punycode")
    sender, reply_to = domain_for(mail["sender"]), domain_for(mail["reply_to"])
    if sender and reply_to and sender != reply_to:
        signals.append("From and Reply-To domains differ")
    return rule_assessment(mail, signals, bool(matches))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--eml", required=True, type=Path)
    parser.add_argument("--model", choices=("rules",), help="Score the email with offline rules")
    parser.add_argument("--denylist", type=Path, help="Local list of domains to flag when scoring")
    args = parser.parse_args()
    if args.denylist and not args.model:
        parser.error("--denylist requires --model rules")
    try:
        mail = extract(args.eml.read_bytes())
        result = mail
        if args.model:
            denylist = set()
            if args.denylist:
                for line in args.denylist.read_text(encoding="utf-8").splitlines():
                    domain = line.partition("#")[0].strip()
                    if domain:
                        denylist.add(normalize_host(domain))
            score, indicators = analyze_rules(mail, denylist)
            result = {"score": score, "high_risk": score >= 61, "indicators": indicators}
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())

