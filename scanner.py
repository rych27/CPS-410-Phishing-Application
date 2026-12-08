"""Extract sender, subject, body and links from a saved email."""
import argparse
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import json
from pathlib import Path
import re

URL = re.compile(r"""(?:https?://|www\.)[^\s<>"']+""", re.I)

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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--eml", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(extract(args.eml.read_bytes()), indent=2))
        return 0
    except OSError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
"""make sure to add more later"""
