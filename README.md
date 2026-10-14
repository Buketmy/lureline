# lureline

Şüpheli bir e-postanın oltalama (phishing) olup olmadığına bakan küçük bir
komut satırı aracı. Maili `.eml` olarak kaydedip verirsin; gönderene,
linklere, eklere ve metne bakıp 100 üzerinden bir puan verir ve nedenlerini
tek tek yazar.

Türkiye'de en sık gelen oltalama maillerini (sahte PTT kargo, e-Devlet vergi
iadesi, banka uyarıları) özellikle göz önünde bulundurdum.

![örnek rapor](docs/ornek-rapor.png)

## Kurulum

```
pip install git+https://github.com/Buketmy/lureline
```

Python 3.9 ve üstü yeterli, başka paket gerekmiyor.

## Kullanım

```
lureline mail.eml
lureline mail.eml --html rapor.html
lureline *.eml --json
lureline mail.eml --lang en
```

Gmail'de maili açıp "Orijinali göster" ve sonra "Orijinali indir" ile,
Outlook'ta "Farklı kaydet" ile `.eml` dosyası alabilirsin.

Mail oltalama gibi görünüyorsa çıkış kodu 1, görünmüyorsa 0 olur.

## Neye bakıyor

- Gönderen: görünen isimde başka bir adres yazması, marka taklidi yapan alan
  adları (paypa1.com, garantı.com, ptt-kargo-takip...), cevapların başka bir
  adrese gitmesi, SPF, DKIM ve DMARC sonuçları
- Linkler: yazısı başka bir adresi gösteren linkler, IP adresine giden
  linkler, @ hilesi, kısaltılmış linkler, başka alfabeden benzer harfler,
  ücretsiz barındırma siteleri, https olmayan giriş sayfaları
- Ekler: çalıştırılabilir dosyalar, çift uzantı (fatura.pdf.exe), dosya adını
  ters gösteren gizli karakter, makrolu Office belgeleri, içinden program
  çıkan arşivler, HTML eklerde gizli dosya ya da sahte giriş formu
- Metin: "24 saat içinde", "hesabınız askıya alınacak" gibi acele ettiren
  ifadeler, şifre, TC kimlik ve kart bilgisi istekleri, gizlenmiş yazılar

Hiçbir yere bağlanmaz, linkleri açmaz, ekleri çalıştırmaz. Sadece dosyayı
okur.

## Örnekler

`samples/` klasöründe denemek için beş mail var: dördü sahte, biri normal bir
bülten. Hepsi `.example` alan adları kullanıyor, gerçek bir siteye gitmiyor.

```
lureline samples/ptt-kargo.eml
```

## Test

```
pip install pytest
pytest
```

## Not

Puan bir tahmin, kesin hüküm değil. Gerçek bir kurumun maili de bazı işaretleri
taşıyabilir, iyi hazırlanmış bir oltalama maili de bazılarını atlatabilir. Emin
olmadığın bir maili kurumun kendi sitesinden ya da telefonundan kontrol et.

## English

lureline scores a saved e-mail (.eml) for phishing signs: spoofed senders,
look-alike domains, links that hide where they go, dangerous attachments and
pressure wording. It knows the common Turkish lures and also reports in
English with `--lang en`.
