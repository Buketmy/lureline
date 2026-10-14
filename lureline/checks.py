"""The checks. Each one adds a Finding with some points; points add up to a score."""

from __future__ import annotations

import io
import ipaddress
import re
import zipfile
from dataclasses import dataclass, field

from . import domains as d
from .mail import Mail, domain_of


@dataclass
class Finding:
    code: str
    points: int
    detail: str = ""
    items: list = field(default_factory=list)  # links, files, phrases behind it


FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "yandex.com", "yandex.ru",
             "proton.me", "protonmail.com", "icloud.com", "mail.ru", "gmx.com", "aol.com"}

RISKY_HOSTING = ("firebaseapp.com", "web.app", "pages.dev", "workers.dev", "github.io", "glitch.me",
                 "netlify.app", "vercel.app", "weebly.com", "wixsite.com", "000webhostapp.com",
                 "ngrok.io", "ngrok-free.app", "trycloudflare.com", "ipfs.io", "r2.dev",
                 "blogspot.com", "forms.gle", "typeform.com", "jotform.com")

DANGEROUS_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
                 ".wsf", ".hta", ".ps1", ".msi", ".jar", ".lnk", ".iso", ".img", ".vhd", ".vhdx",
                 ".cpl", ".reg", ".xll", ".appx", ".msix", ".one", ".chm"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".ppam"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".rtf"}

URGENT = [
    # Turkish
    "son gün", "son 24 saat", "24 saat içinde", "48 saat içinde", "hemen", "acil", "askıya alın",
    "kapatılacak", "bloke", "iptal edilecek", "derhal", "son uyarı", "gecikme cezası", "icra",
    "teslim edilemedi", "adres bilginiz eksik", "ödenmemiş",
    # English
    "urgent", "immediately", "within 24 hours", "account suspended", "will be suspended",
    "will be closed", "final notice", "action required", "unusual activity", "verify now",
]
CREDENTIALS = [
    "şifrenizi", "şifreniz ile", "şifrenizle", "şifreniz ve", "parolanızı", "parolanız ile",
    "tc kimlik", "t.c. kimlik", "kimlik numaranız", "kart numaranız", "kart bilgileriniz",
    "cvv", "cvc", "son kullanma tarihi", "güvenlik kodu", "sms kodu", "doğrulama kodunu",
    "your password", "enter your password", "credit card", "card number", "security code",
    "verify your account", "confirm your identity", "login details", "sign in to confirm",
]
RTL_OVERRIDE = chr(0x202E)  # right-to-left override: makes "faturaexe.pdf" out of a .exe name
LOGIN_WORDS = ("login", "signin", "sign-in", "giris", "giriş", "verify", "dogrula", "doğrula",
               "account", "hesap", "secure", "update", "guncelle", "güncelle", "odeme", "ödeme")


def run(m: Mail) -> list:
    out = []
    for check in (sender_checks, auth_checks, link_checks, attachment_checks, body_checks):
        out.extend(check(m))
    return out


def score(findings) -> int:
    return min(100, sum(f.points for f in findings))


def verdict(points: int) -> str:
    if points >= 60:
        return "phish"
    if points >= 30:
        return "suspicious"
    return "low"


# ---------------------------------------------------------------- sender

def sender_checks(m: Mail) -> list:
    out = []
    dom = m.from_domain
    reg = d.registered(dom) if dom else ""

    # "PayPal Destek <support@paypal.com>" sent from another address
    shown = re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", m.from_name)
    shown += [h for h in re.findall(r"\b((?:[\w-]+\.)+(?:com|net|org|tr|gov|info|io|co))\b", m.from_name.lower())]
    for other in shown:
        if dom and d.registered(other.lower()) != reg:
            out.append(Finding("display_spoof", 25, f"{m.from_name} <{m.from_addr}>"))
            break

    brand, how = d.brand_lookalike(dom)
    if brand:
        out.append(Finding("sender_lookalike", 40 if how == "lookalike" else 30, dom, [brand]))
    else:
        named = d.brand_in_text(m.from_name)
        if named and dom and not d.official(dom, named):
            out.append(Finding("brand_display", 35, f"{m.from_name} <{m.from_addr}>", [named]))
        else:
            named = d.brand_in_text(m.subject)
            if named and dom and not d.official(dom, named):
                out.append(Finding("brand_subject", 10, m.subject, [named]))

    replies = [a for a in m.reply_to if domain_of(a) and d.registered(domain_of(a)) != reg]
    if replies and dom:
        free = any(domain_of(a) in FREE_MAIL for a in replies)
        out.append(Finding("reply_to", 25 if free else 15, ", ".join(replies)))

    rp = domain_of(m.return_path)
    if rp and dom and d.registered(rp) != reg and not _passes(m, "dmarc"):
        out.append(Finding("return_path", 5, m.return_path))
    return out


# ---------------------------------------------------------------- SPF / DKIM / DMARC

def auth_result(m: Mail, mech: str) -> str:
    """Result for spf, dkim or dmarc from Authentication-Results, '' if absent."""
    for header in m.auth_results:
        hit = re.search(rf"\b{mech}\s*=\s*([a-z]+)", header, re.I)
        if hit:
            return hit.group(1).lower()
    return ""


def _passes(m: Mail, mech: str) -> bool:
    return auth_result(m, mech) == "pass"


def auth_checks(m: Mail) -> list:
    out = []
    dmarc, spf, dkim = auth_result(m, "dmarc"), auth_result(m, "spf"), auth_result(m, "dkim")
    if dmarc == "fail":
        out.append(Finding("dmarc_fail", 35, f"dmarc={dmarc}"))
    if spf in ("fail", "softfail"):
        out.append(Finding("spf_fail", 15, f"spf={spf}"))
    if dkim == "fail":
        out.append(Finding("dkim_fail", 10, f"dkim={dkim}"))
    return out


# ---------------------------------------------------------------- links

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d+", host))  # http://3232235777/ style


def link_checks(m: Mail) -> list:
    hits = {}

    def add(code, points, url):
        f = hits.setdefault(code, Finding(code, points))
        if url not in f.items:
            f.items.append(url)

    for link in m.links:
        href = link.href.strip()
        low = href.lower()
        if low.startswith(("javascript:", "data:", "vbscript:")):
            add("script_link", 30, href[:80])
            continue
        if low.startswith("mailto:") or low.startswith("tel:") or low.startswith("#"):
            continue
        host = d.host_of(href)
        if not host:
            continue
        if _is_ip(host):
            add("ip_link", 25, href)
        if "@" in (href.split("//", 1)[-1].split("/", 1)[0]):
            add("userinfo_link", 25, href)  # http://paypal.com@evil.example/
        if d.registered(host) in d.SHORTENERS or host in d.SHORTENERS:
            add("short_link", 10, href)
        if host.startswith("xn--") or ".xn--" in host or d.mixed_script(host):
            add("punycode_link", 30, f"{href}  ({d.to_unicode(host)})")
        brand, how = d.brand_lookalike(host)
        if brand:
            add("brand_link", 30 if how == "lookalike" else 25, f"{href}  ({brand})")
        if any(host == h or host.endswith("." + h) for h in RISKY_HOSTING) or "sites.google.com" in low \
                or "docs.google.com/forms" in low:
            add("free_hosting", 10, href)
        if low.startswith("http://") and any(w in low or w in link.text.lower() for w in LOGIN_WORDS):
            add("plain_http", 10, href)
        # the text says one site, the link goes to another
        shown = d.host_of(link.text) if re.match(r"^\s*(https?://|www\.)\S+$", link.text, re.I) \
            else (link.text.strip().lower() if re.fullmatch(r"(?:[\w-]+\.)+[a-z]{2,}", link.text.strip().lower()) else "")
        if shown and d.registered(shown) != d.registered(host):
            add("text_mismatch", 30, f"{link.text}  ->  {href}")

    for action in m.forms:
        if action.lower().startswith("http"):
            add("form_in_mail", 30, action)
    return list(hits.values())


# ---------------------------------------------------------------- attachments

def _exts(name: str) -> list:
    name = name.lower().strip().rstrip(".")
    parts = name.split(".")
    return ["." + p.strip() for p in parts[1:]]


def attachment_checks(m: Mail) -> list:
    hits = {}

    def add(code, points, item):
        f = hits.setdefault(code, Finding(code, points))
        f.items.append(item)

    for a in m.attachments:
        name = a.filename
        exts = _exts(name)
        last = exts[-1] if exts else ""
        label = f"{name}  sha256:{a.sha256}"
        if RTL_OVERRIDE in name:
            add("rtl_name", 40, label)
        if last in DANGEROUS_EXT:
            if len(exts) >= 2 and exts[-2] in DOC_EXT:
                add("double_ext", 40, label)
            else:
                add("dangerous_file", 40, label)
        elif a.data[:2] == b"MZ":
            add("hidden_exe", 40, label)  # a program dressed as something else
        if last in MACRO_EXT or _has_macros(a.data):
            add("macro_doc", 35, label)
        if last in (".html", ".htm", ".shtml", ".svg", ".xhtml"):
            text = a.data.decode("utf-8", "replace").lower()
            if any(k in text for k in ("atob(", "new blob(", "mssaveoropenblob", "window.location",
                                       "document.write(unescape", "type=\"password\"", "type='password'")):
                add("html_smuggling", 35, label)
            else:
                add("html_attachment", 15, label)
        if last in ARCHIVE_EXT:
            inner, encrypted = _zip_listing(a.data)
            if encrypted:
                add("locked_archive", 25, label)
            for n in inner:
                if _exts(n) and _exts(n)[-1] in DANGEROUS_EXT:
                    add("archive_exe", 40, f"{name} / {n}")
    return list(hits.values())


def _has_macros(data: bytes) -> bool:
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return any(n.lower().endswith("vbaproject.bin") for n in z.namelist())
        except zipfile.BadZipFile:
            return False
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":  # old .doc/.xls
        return b"V\x00B\x00A" in data or b"_VBA_PROJECT" in data
    return False


def _zip_listing(data: bytes):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            return [i.filename for i in infos], any(i.flag_bits & 0x1 for i in infos)
    except (zipfile.BadZipFile, ValueError):
        return [], False


# ---------------------------------------------------------------- body

def _fold(text: str) -> str:
    return text.replace("İ", "i").replace("I", "ı").lower()


def body_checks(m: Mail) -> list:
    out = []
    text = _fold(m.subject + "\n" + m.visible_text)
    urgent = [p for p in URGENT if p in text]
    if urgent:
        out.append(Finding("urgency", 15 if len(urgent) > 1 else 10, items=urgent[:6]))
    creds = [p for p in CREDENTIALS if p in text]
    if creds:
        out.append(Finding("asks_secrets", 15, items=creds[:6]))
    if m.hidden_text >= 200:
        out.append(Finding("hidden_text", 10))
    if m.images and m.links and len(m.visible_text.strip()) < 40:
        out.append(Finding("image_only", 10))
    return out
