import io
import json
import os
import zipfile
from email.message import EmailMessage

import pytest

from lureline import checks, cli, domains, mail

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def make(frm, subject="Merhaba", html=None, text="Merhaba", auth=None, reply=None, attachments=()):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = "mx.test; " + auth
    m["From"] = frm
    m["To"] = "ayse@posta.example"
    if reply:
        m["Reply-To"] = reply
    m["Subject"] = subject
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data, ctype in attachments:
        main, sub = ctype.split("/")
        m.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return mail.parse_bytes(bytes(m))


def codes(m):
    return {f.code for f in checks.run(m)}


# ---- domains

@pytest.mark.parametrize("host,brand", [
    ("paypa1.com", "PayPal"),
    ("paypal.com.secure-login.example", "PayPal"),
    ("ptt-kargo-teslimat.example", "PTT"),
    ("garantı.com".encode("idna").decode(), "Garanti BBVA"),
    ("аpple.com".encode("idna").decode(), "Apple"),  # first letter is Cyrillic
    ("trendyoI.com", "Trendyol"),
    ("e-devlet-giris.example", "e-Devlet"),
])
def test_lookalikes(host, brand):
    assert domains.brand_lookalike(host)[0] == brand


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "mail.ziraatbank.com.tr", "fonts.googleapis.com",
    "s3.amazonaws.com", "outlook.office365.com", "groups.google.com", "startups.com",
    "kitapkulubu.example", "turkiye.gov.tr", "giris.turkiye.gov.tr",
])
def test_real_domains_are_left_alone(host):
    assert domains.brand_lookalike(host) == (None, None)


def test_registered_domain():
    assert domains.registered("mail.ziraat.com.tr") == "ziraat.com.tr"
    assert domains.registered("a.b.paypal.com.evil.example") == "evil.example"


def test_brand_in_text_needs_whole_word():
    assert domains.brand_in_text("PTT Kargo") == "PTT"
    assert domains.brand_in_text("Yurtiçi Kargo Bilgilendirme") == "Yurtiçi Kargo"
    assert domains.brand_in_text("Getiriyoruz") is None


# ---- sender

def test_display_name_with_other_address():
    m = make('"service@paypal.com" <alert@notify.example>')
    assert "display_spoof" in codes(m)


def test_brand_in_display_name_from_wrong_domain():
    m = make("Ziraat Bankası <bilgi@ziraat-guvenlik.example>")
    assert "sender_lookalike" in codes(m)
    m = make("Akbank <noreply@duyuru-merkezi.example>")
    assert "brand_display" in codes(m)


def test_reply_to_free_mail():
    m = make("Destek <destek@firma.example>", reply="firma.destek@gmail.com")
    found = {f.code: f for f in checks.run(m)}
    assert found["reply_to"].points == 25


def test_auth_results():
    m = make("A <a@firma.example>", auth="spf=softfail smtp.mailfrom=firma.example; dkim=fail; dmarc=fail")
    assert {"dmarc_fail", "spf_fail", "dkim_fail"} <= codes(m)
    m = make("A <a@firma.example>", auth="spf=pass; dkim=pass; dmarc=pass")
    assert not codes(m) & {"dmarc_fail", "spf_fail", "dkim_fail"}


# ---- links

def test_link_text_points_elsewhere():
    m = make("A <a@firma.example>", html='<a href="http://odeme.example/x">https://www.garantibbva.com.tr</a>')
    assert "text_mismatch" in codes(m)


def test_same_site_link_text_is_fine():
    m = make("A <a@firma.example>", html='<a href="https://www.firma.example/kampanya">firma.example</a>')
    assert "text_mismatch" not in codes(m)


@pytest.mark.parametrize("href,code", [
    ("http://192.0.2.10/login", "ip_link"),
    ("https://paypal.com@evil.example/", "userinfo_link"),
    ("https://bit.ly/abc123", "short_link"),
    ("https://xn--pple-43d.com/id", "punycode_link"),
    ("javascript:alert(1)", "script_link"),
    ("https://kargo-takip.web.app/", "free_hosting"),
    ("http://hesap-guncelle.example/giris", "plain_http"),
])
def test_bad_links(href, code):
    m = make("A <a@firma.example>", html=f'<a href="{href}">tıkla</a>')
    assert code in codes(m)


def test_form_inside_mail():
    m = make("A <a@firma.example>", html='<form action="https://topla.example/p"><input name="p"></form>')
    assert "form_in_mail" in codes(m)


def test_plain_text_links_are_found():
    m = make("A <a@firma.example>", text="Hemen girin: http://192.0.2.7/odeme.")
    assert any(l.href == "http://192.0.2.7/odeme" for l in m.links)
    assert "ip_link" in codes(m)


# ---- attachments

def test_double_extension_and_rtl_name():
    m = make("A <a@firma.example>", attachments=[("fatura.pdf.exe", b"MZ..", "application/octet-stream")])
    assert "double_ext" in codes(m)
    rtl = "fatura" + chr(0x202E) + "fdp.exe"
    m = make("A <a@firma.example>", attachments=[(rtl, b"MZ..", "application/octet-stream")])
    assert "rtl_name" in codes(m)


def test_program_hiding_behind_pdf_name():
    m = make("A <a@firma.example>", attachments=[("dekont.pdf", b"MZ\x90\x00", "application/pdf")])
    assert "hidden_exe" in codes(m)


def test_macro_document():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w/>")
        z.writestr("word/vbaProject.bin", b"\x00")
    m = make("A <a@firma.example>", attachments=[("teklif.docx", buf.getvalue(), "application/octet-stream")])
    assert "macro_doc" in codes(m)


def test_archive_with_program_and_html_smuggling():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("belge.pdf.lnk", b"x")
    page = b"<script>var b=new Blob([atob('QQ==')])</script>"
    m = make("A <a@firma.example>", attachments=[("belge.zip", buf.getvalue(), "application/zip"),
                                                 ("goruntule.html", page, "text/html")])
    assert {"archive_exe", "html_smuggling"} <= codes(m)


def test_normal_attachment_is_fine():
    m = make("A <a@firma.example>", attachments=[("rapor.pdf", b"%PDF-1.7 ...", "application/pdf")])
    assert not codes(m)


# ---- body

def test_urgency_and_secrets_in_html_part():
    m = make("A <a@firma.example>", text="Bilgilendirme",
             html="<p>Hesabınız 24 saat içinde askıya alınacak. T.C. kimlik numaranız ve şifreniz ile giriş yapın.</p>")
    assert {"urgency", "asks_secrets"} <= codes(m)


def test_archive_password_is_not_a_password_request():
    m = make("A <a@firma.example>", text="The archive password is 2041.")
    assert "asks_secrets" not in codes(m)


# ---- whole mails

def test_legit_looking_shop_mail_is_low():
    html = ('<p>Siparişiniz kargoya verildi.</p>'
            '<a href="https://www.trendyol.com/hesabim/siparislerim">Siparişlerim</a>'
            '<img src="https://cdn.dsmcdn.com/logo.png">')
    m = make("Trendyol <noreply@trendyol.com>", subject="Siparişin yola çıktı", html=html,
             auth="spf=pass; dkim=pass header.d=trendyol.com; dmarc=pass")
    assert checks.score(checks.run(m)) < 30


def test_legit_google_alert_is_low():
    html = '<p>New sign-in on Windows</p><a href="https://myaccount.google.com/notifications">Check activity</a>'
    m = make("Google <no-reply@accounts.google.com>", subject="Security alert", html=html,
             auth="spf=pass; dkim=pass header.d=accounts.google.com; dmarc=pass")
    assert checks.score(checks.run(m)) < 30


@pytest.mark.parametrize("name,low", [
    ("bulten.eml", True), ("ptt-kargo.eml", False), ("edevlet-iade.eml", False),
    ("paypal.eml", False), ("invoice.eml", False),
])
def test_samples(name, low):
    m = mail.load(os.path.join(SAMPLES, name))
    v = checks.verdict(checks.score(checks.run(m)))
    assert (v == "low") == low


# ---- command line

def test_cli_text_json_and_html(tmp_path, capsys):
    sample = os.path.join(SAMPLES, "ptt-kargo.eml")
    out = tmp_path / "rapor.html"
    assert cli.main([sample, "--lang", "tr", "--no-color", "--html", str(out)]) == 1
    text = capsys.readouterr().out
    assert "Büyük ihtimalle oltalama" in text
    page = out.read_text(encoding="utf-8")
    assert "<h1>" in page and "ptt-teslimat.example" in page

    assert cli.main([os.path.join(SAMPLES, "bulten.eml"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "low" and data["auth"]["dmarc"] == "pass"


def test_cli_missing_file(capsys):
    assert cli.main(["yok.eml"]) == 2


def test_header_control_characters_do_not_reach_terminal(capsys):
    esc = chr(0x1b)
    m = make("A <a@firma.example>", subject="Fatura" + esc + "[2J")
    from lureline import report
    from lureline.texts import TEXTS
    out = report.text_report(m, checks.run(m), TEXTS["en"])
    assert esc not in out
