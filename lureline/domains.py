"""Brand list and look-alike domain detection."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

# brand name -> (words that point to it, its real domains)
# Short words (3 letters) are only matched as a whole word, never fuzzy.
BRANDS = {
    "e-Devlet": (["edevlet", "e-devlet", "turkiye.gov"], ["turkiye.gov.tr"]),
    "GİB": (["gib"], ["gib.gov.tr", "hazine.gov.tr"]),
    "SGK": (["sgk"], ["sgk.gov.tr"]),
    "PTT": (["ptt", "pttkargo"], ["ptt.gov.tr", "pttavm.com", "pttkargo.com.tr"]),
    "Yurtiçi Kargo": (["yurtici", "yurticikargo"], ["yurticikargo.com"]),
    "Aras Kargo": (["araskargo"], ["araskargo.com.tr"]),
    "MNG Kargo": (["mngkargo"], ["mngkargo.com.tr"]),
    "Ziraat Bankası": (["ziraat", "ziraatbank"], ["ziraatbank.com.tr", "ziraat.com.tr"]),
    "Garanti BBVA": (["garanti", "garantibbva"], ["garantibbva.com.tr", "garanti.com.tr"]),
    "İş Bankası": (["isbank", "isbankasi"], ["isbank.com.tr"]),
    "Akbank": (["akbank"], ["akbank.com"]),
    "Yapı Kredi": (["yapikredi"], ["yapikredi.com.tr"]),
    "VakıfBank": (["vakifbank"], ["vakifbank.com.tr"]),
    "Halkbank": (["halkbank"], ["halkbank.com.tr"]),
    "QNB": (["qnb", "finansbank"], ["qnb.com.tr", "qnbfinansbank.com"]),
    "Enpara": (["enpara"], ["enpara.com"]),
    "DenizBank": (["denizbank"], ["denizbank.com"]),
    "Papara": (["papara"], ["papara.com"]),
    "Trendyol": (["trendyol"], ["trendyol.com"]),
    "Hepsiburada": (["hepsiburada"], ["hepsiburada.com"]),
    "sahibinden": (["sahibinden"], ["sahibinden.com"]),
    "Getir": (["getir"], ["getir.com"]),
    "Turkcell": (["turkcell"], ["turkcell.com.tr"]),
    "Vodafone": (["vodafone"], ["vodafone.com.tr", "vodafone.com"]),
    "Türk Telekom": (["turktelekom"], ["turktelekom.com.tr"]),
    "PayPal": (["paypal"], ["paypal.com", "paypal.me", "paypalobjects.com"]),
    "Microsoft": (["microsoft", "office365", "outlook", "onedrive"],
                  ["microsoft.com", "live.com", "outlook.com", "office.com", "office365.com",
                   "microsoftonline.com", "sharepoint.com", "onedrive.com"]),
    "Apple": (["apple", "icloud", "appleid"], ["apple.com", "icloud.com"]),
    "Google": (["google", "gmail"], ["google.com", "gmail.com", "googlemail.com", "youtube.com", "googleapis.com",
                                     "googleusercontent.com", "gstatic.com", "googletagmanager.com",
                                     "google-analytics.com", "googlesyndication.com", "googleadservices.com"]),
    "Amazon": (["amazon"], ["amazon.com", "amazon.com.tr", "amazon.de", "amazon.co.uk", "amazon.co.jp",
                           "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amazonses.com"]),
    "Netflix": (["netflix"], ["netflix.com"]),
    "DHL": (["dhl"], ["dhl.com", "dhl.com.tr", "dhl.de"]),
    "FedEx": (["fedex"], ["fedex.com"]),
    "Instagram": (["instagram"], ["instagram.com", "cdninstagram.com"]),
    "Facebook": (["facebook"], ["facebook.com", "facebookmail.com", "meta.com", "fb.com"]),
    "LinkedIn": (["linkedin"], ["linkedin.com"]),
    "WhatsApp": (["whatsapp"], ["whatsapp.com"]),
    "Binance": (["binance"], ["binance.com", "binance.tr"]),
}

# second level parts that come before the real name: x.com.tr, x.gov.tr ...
_TWO_PART = {
    "com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "bel.tr", "k12.tr", "gen.tr", "web.tr",
    "co.uk", "org.uk", "ac.uk", "com.au", "com.br", "co.jp", "com.de", "co.in", "com.mx",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "v.gd", "lnkd.in",
}

# letters that look like others, plus Turkish letters people swap in
_CONFUSABLE = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s",
    "ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ԁ": "d", "ɡ": "g", "ո": "n", "ν": "v", "ο": "o", "κ": "k",
})


def host_of(url: str) -> str:
    url = url.strip()
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.strip(".").lower()


def registered(host: str) -> str:
    """paypal.com.secure-login.xyz -> secure-login.xyz, mail.ziraat.com.tr -> ziraat.com.tr"""
    parts = host.strip(".").lower().split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def to_unicode(host: str) -> str:
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        out.append(label)
    return ".".join(out)


def skeleton(text: str) -> str:
    text = unicodedata.normalize("NFKC", text.lower()).translate(_CONFUSABLE)
    text = text.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", text)


def words(text: str) -> list:
    return [w for w in re.split(r"[^a-z0-9]+", skeleton_keep_dots(text)) if w]


def skeleton_keep_dots(text: str) -> str:
    return unicodedata.normalize("NFKC", text.lower()).translate(_CONFUSABLE)


def official(host: str, brand: str) -> bool:
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand][1])


def mixed_script(host: str) -> bool:
    """True when a label mixes Latin with Cyrillic or Greek letters."""
    for label in to_unicode(host).split("."):
        scripts = set()
        for ch in label:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                scripts.add(name.split(" ")[0])
        if len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
            return True
    return False


def edit_distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_lookalike(host: str):
    """Returns (brand, how) when a host imitates a brand it does not belong to.

    how is "lookalike" (paypa1.com, garantı.com), "inside" (the brand name sits in a
    domain that is not the brand's, like ptt-kargo-teslimat.xyz) or None.
    """
    host = to_unicode(host.lower())
    if not host:
        return None, None
    reg = registered(host)
    reg_label = skeleton(reg.split(".")[0])
    for brand, (keys, _) in BRANDS.items():
        if official(host, brand):
            continue
        for key in keys:
            k = skeleton(key)
            if len(k) <= 3:
                if k in words(host):
                    return brand, "inside"
                continue
            if reg_label == k:
                return brand, "lookalike"  # same name, wrong ending: paypal.co, garanti.xyz
            if k in skeleton(host):
                return brand, "inside"
            if len(k) >= 6 and edit_distance(reg_label, k) == 1:
                return brand, "lookalike"
    return None, None


def brand_in_text(text: str):
    """First brand named in a display name or subject, as a whole word, or None."""
    flat = skeleton_keep_dots(text)
    for brand, (keys, _) in BRANDS.items():
        for key in keys:
            if re.search(r"(?<![a-z0-9])" + re.escape(skeleton_keep_dots(key)) + r"(?![a-z0-9])", flat):
                return brand
    return None
