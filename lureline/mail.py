"""Reads an .eml file and pulls out what the checks need."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser


@dataclass
class Link:
    href: str
    text: str = ""
    in_html: bool = True


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    data: bytes = field(repr=False, default=b"")


@dataclass
class Mail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: list = field(default_factory=list)
    return_path: str = ""
    message_id: str = ""
    date: str = ""
    auth_results: list = field(default_factory=list)
    received: list = field(default_factory=list)
    text: str = ""
    html: str = ""
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    hidden_text: int = 0
    images: int = 0
    attachments: list = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)

    @property
    def visible_text(self) -> str:
        # both parts: the plain part is often a one-line stub
        return " ".join([self.text, strip_tags(self.html)]).strip()


def domain_of(addr: str) -> str:
    addr = (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[1] if "@" in addr else ""


URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"')\]]+""", re.I)


class _HTMLScan(HTMLParser):
    """Collects links with their visible text, forms, images and hidden text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.forms: list[str] = []
        self.images = 0
        self.hidden = 0
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._link_text: list[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        style = a.get("style", "").replace(" ", "").lower()
        if tag in ("div", "span", "p", "td", "font") and (
            "display:none" in style or "font-size:0" in style or "visibility:hidden" in style
        ):
            self._hidden_depth += 1
        elif self._hidden_depth:
            self._hidden_depth += 1
        if tag == "a" and a.get("href"):
            self._href = a["href"].strip()
            self._link_text = []
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "img":
            self.images += 1

    def handle_endtag(self, tag):
        if self._hidden_depth:
            self._hidden_depth -= 1
        if tag == "a" and self._href is not None:
            self.links.append(Link(self._href, " ".join("".join(self._link_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._hidden_depth and data.strip():
            self.hidden += len(data.strip())
        self.text_parts.append(data)
        if self._href is not None:
            self._link_text.append(data)


def strip_tags(html: str) -> str:
    p = _HTMLScan()
    try:
        p.feed(html)
    except Exception:
        return re.sub(r"<[^>]+>", " ", html)
    return " ".join(" ".join(p.text_parts).split())


def load(path: str) -> Mail:
    with open(path, "rb") as fh:
        return parse_bytes(fh.read())


def parse_bytes(raw: bytes) -> Mail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)
    m = Mail()
    m.subject = str(msg.get("Subject", "") or "")
    m.from_name, m.from_addr = parseaddr(str(msg.get("From", "") or ""))
    m.reply_to = [a for _, a in getaddresses([str(v) for v in msg.get_all("Reply-To", [])]) if a]
    m.return_path = parseaddr(str(msg.get("Return-Path", "") or ""))[1]
    m.message_id = str(msg.get("Message-ID", "") or "")
    m.date = str(msg.get("Date", "") or "")
    m.auth_results = [str(v) for v in msg.get_all("Authentication-Results", [])]
    m.received = [str(v) for v in msg.get_all("Received", [])]

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            data = part.get_payload(decode=True) or b""
            m.attachments.append(Attachment(
                filename=filename or "(adsız)",
                content_type=ctype,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                data=data,
            ))
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeDecodeError):
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain":
            m.text += body + "\n"
        else:
            m.html += body + "\n"

    if m.html:
        scan = _HTMLScan()
        try:
            scan.feed(m.html)
        except Exception:
            pass
        m.links.extend(scan.links)
        m.forms = scan.forms
        m.images = scan.images
        m.hidden_text = scan.hidden
    seen = {l.href for l in m.links}
    for url in URL_RE.findall(m.text):
        url = url.rstrip(".,;:!?")
        if url not in seen:
            seen.add(url)
            m.links.append(Link(url, "", in_html=False))
    return m
