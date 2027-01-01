# NOCER

Okul ya da kurum ağının sertifikasını (MEB gibi) rebuild yapmadan açıp kapatır.

Açık bir sertifikanın sahibi, o ağdaki şifreli trafiğini okuyabilir. Bu yüzden kural tek:
**listede OFF olan sertifika hiçbir yerde kalmaz.** NOCER siler, sonra silinip silinmediğine
bakar; bir yerde kaldıysa yerini söyler.

    nocer                  ekran (sifreyi kendisi sorar)
    nocer list             ne acik, ne kapali
    nocer add <dosya>      ekler, kapali baslar
    nocer enable <ad>      acar
    nocer disable <ad>     her yerden kapatir
    nocer remove <ad>      kapatir ve siler

Ekranda: `↑ ↓` seç, `ENTER` aç/kapat, `A` ekle, `D` sil, `X` kapat. Listenin altında yalnızca
yapılması gereken bir şey varsa yazı çıkar (`RESTART FIREFOX` gibi).

## Açık sertifikaya kim güvenir?

| Nerede | Kim | Ne zaman |
| --- | --- | --- |
| `/run/nocer-ca-bundle.crt` | `curl`, `git`, `python`, `node`, `nix` ve `SSL_CERT_FILE` okuyan her şey | Yeni açılan programda |
| `/run/nocer-nix.conf` | `nix-daemon` (rebuild'in indirdiği hazır paketler) | Sonraki indirmede |
| Firefox politikası | Firefox | Yeniden başlayınca |
| `~/.pki/nssdb`, `~/.local/share/pki/nssdb` | Discord, VS Code, Spotify, Obsidian, Chromium | Yeniden başlayınca |
| Flatpak | Dosya onlara açıktır (`flatpak.nix`); kendi deposunu kullanan uygulama okumayabilir | Yeniden başlayınca |

**Güvenmeyenler (bilerek):** Java, ClamAV ve diğer arka plan servisleri. Nix'in derleme
sırasında kendi korumalı alanında indirdiği kaynaklar da (git, cargo) bu listeyi görmez.

## Kapatınca

- Yukarıdaki dosyalardan çıkar.
- Bütün kullanıcıların Firefox, Thunderbird ve LibreWolf profillerinden, ortak depolarından ve
  Flatpak uygulamalarının depolarından **içeriğine bakılarak** silinir. Firefox, politikayla
  gelen sertifikayı profiline kopyalar ve kendisi silmez.
- Aynı sertifikayı elle de eklediysen o kopya da silinir.
- Sonra hepsine yeniden bakılır. Bir yerde kaldıysa `IS OFF BUT STILL IN …` yazar ve `D` onu
  listeden silmez, unutulmasın diye.
- O sırada açık olan program eskisini bilir: `RESTART …` satırında adı yazar. NOCER yalnızca
  sertifika deposunu açık tutan programları görebilir; emin olmak için oturumu kapatıp aç.

Her oturum açılışında aynı temizlik yeniden yapılır, açık sertifika varsa bildirim gelir.

## Dosyalar

`/var/lib/nocer/certs/` içindeki her dosya bir sertifikadır, `enabled/` içindeki bağlantı onu
açar. Bozulabilecek ayrı bir liste yoktur; gerisi bu ikisinden üretilir. `index.json` yalnızca
0.0.4 içindir: eski bir nesilden açılırsa kapalı olanı yeniden açmasın. Yalnızca root yazabilir.

Eklerken bağlantı (symlink), birden fazla sertifika taşıyan dosya ve zaten listede olan
sertifika reddedilir; depoya dosyanın kendisi değil, yalnızca içindeki sertifika yazılır.

| Birim | İş |
| --- | --- |
| `nocer-sync` | Açılışta ve sistem listesi değişince dosyaları üretir |
| `nocer-rebuild` (`.path`) | `enabled/` NOCER dışında değişirse aynısını yapar |
| `nocer-login` (kullanıcı) | Bildirim ve girişte temizlik |

## Seçenekler

`programs.nocer.enable = true;`

| Seçenek | Varsayılan | Açıklama |
| --- | --- | --- |
| `stateDir` | `/var/lib/nocer` | Sertifikalar |
| `bundlePath` | `/run/nocer-ca-bundle.crt` | Birleşik liste |
| `setGlobalEnv` | `true` | `SSL_CERT_FILE` ve benzerleri, ayrıca `nix-daemon` |
| `manageFirefoxPolicy` | `true` | Firefox politikasını Nix politikaları + sertifikalarla birleştirir |

Lisans: THORNS'un geri kalanı gibi **CC BY-NC-SA 4.0**.
