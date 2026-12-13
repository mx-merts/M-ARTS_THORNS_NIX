# CELL 0.3.5

THORNS'un izole hücreleri: kontrolü kullanıcıda olan bir distrobox. Her hücre
**kapalı** başlar; neye erişeceğine (kanallar) sen karar verirsin. Gerçek
`$HOME` asla bağlanmaz.

| Zar | Çalışma zamanı | Çekirdek | Ne için |
|---|---|---|---|
| `BARE` | crun | THORNS ile ortak | Tam hız, pencere, GPU, aygıtlar |
| `WALL` | krun (KVM microVM) | Kendi çekirdeği | Daha güçlü izolasyon (terminal + ağ + paylaşım) |

## Komutlar

```
CELL                              durum tablosu (numaralı)
CELL NEW [ad BARE|WALL KANAL..]   yeni hücre (argümansız: sihirbaz)
CELL WAKE [no|ad]                 uyandır + kabuk (uyanık BARE'de ikinci kabuk)
CELL SLEEP [no|ad]                uyut
CELL <hücre> RUN <komut..>        tek komut
CELL <hücre> OPEN|SEAL <KANAL..>  kanal aç / kapat (sonraki uyanışta)
CELL <hücre> SNAP [ad]            sistem anlık görüntüsü al / listele
CELL <hücre> RESET <ad> [--wipe-home]   anlık görüntüye dön (ev klasörü kalır)
CELL <hücre> SNAP DROP <ad>       anlık görüntüyü sil (sorar)
CELL <hücre> FEED <dosya..>       dosyaları hücreye ver (/root)      (PUSH)
CELL <hücre> EJECT <yol..>        hücreden ~/Cells/<hücre>/ altına al (PULL)
CELL <hücre> EXPORT [uyg] [--remove]    uygulamayı KDE menüsüne ekle / listele
CELL <hücre> LIMIT <cpu> <ram_mib>      kaynak sınırı (BARE'de 0 = sınırsız)
CELL <hücre> PORT [n..] [--remove]      hücredeki portu THORNS'ta 127.0.0.1'e aç (BARE)
CELL <hücre> BLACKARCH            BlackArch deposunu ekle (strap.sh doğrulamalı)
CELL SPLIT <hücre> <yeni>         hücreyi klonla                     (CLONE)
CELL LYSE [no|ad]                 hücreyi yok et (sorar)            (RM)
CELL TRIM                         uyuyan hücrelerin pacman önbelleğini boşalt
```

Menüler: ↑↓ (ya da j/k), rakam = o satıra atla, Space = işaretle, Enter, q = vazgeç.
`WAKE` sonrası: Enter = uyan, `e` = sadece bu oturum için kanal değiştir, `s` = değiştir ve kaydet.

## Kanallar

| Kanal | BARE | WALL |
|---|---|---|
| `NET` internet (SKIN kuralları geçerli) | ✅ | ✅ (DNS TCP'ye zorlanır) |
| `WIN` Wayland pencere + pano | ✅ | — |
| `GPU` `/dev/dri` | ✅ | — |
| `SHR` `~/Cells/<hücre>` ↔ `/mnt/share` | ✅ | ✅ |
| `CAM` `/dev/video*` | ✅ | — |
| `USB` tek aygıt, her uyanışta sorulur | ✅ | — |
| `AUD` hoparlör (kayıt yapamaz) | ✅ | — |
| `MIC` mikrofon | ✅ | — |
| `BUS` bildirim + dosya seçici | sonraki sürüm | |

### Ses (AUD / MIC)

Hücreye THORNS'un PipeWire soketi **verilmez**. Her uyanışta `pw-container`
kısıtlı bir soket açar (`pipewire.access=restricted`), hücre kapanınca soket de
kapanır. Pulse soketi hiç verilmez (CVE-2026-5674).

Kısıtlı istemcinin PipeWire varsayılanı "her şeyi gör" (`rx`): `adapter`
fabrikasıyla sunucuda doğrudan mikrofon / kamera düğümü açabilir. Bu yüzden
WirePlumber'da **izin listesi** var (`default.nix`, `90-cell-access`):

| Profil | Görünen |
|---|---|
| `cell.aud` | `client-node`, hoparlörler, giriş portları |
| `cell.mic` | `client-node`, mikrofonlar, çıkış portları |
| `cell.aud-mic` | ikisi |

Monitor portları (çalan sesi dinleme) hiçbir profilde yok. Bağlantı kontrolü
PipeWire çekirdeğinde: göremediğin düğüme bağlanamazsın. `pipewire.sec.*`
etiketlerini istemci değiştiremez. 30 Kasım 2026'da doğrulandı: AUD ile kayıt
boş (44 bayt), MIC ile dolu; `adapter` fabrikası "unknown factory".

Hücrede `pipewire-pulse` kuruluysa (`pacman -S pipewire-pulse`) PulseAudio
konuşan uygulamalar için hücre içinde otomatik başlar.

### X11 / Java GUI (Burp, ZAP, Ghidra)

THORNS'un X sunucusu hücreye verilmez. Hücrede `xwayland-satellite` kuruluysa
WIN açıkken hücrenin **kendi** X sunucusu (`DISPLAY=:0`) otomatik başlar ve
pencereleri Wayland'e çevirir; X11 hücrenin içinde kalır. Java için
`_JAVA_AWT_WM_NONREPARENTING=1` da verilir (yoksa pencere boş/gri açılabiliyor).
`jre21-openjdk` `libxtst`'yi çekmiyor, elle kur:

```
CELL <hücre> RUN pacman -S --needed xwayland-satellite jre21-openjdk libxtst ttf-dejavu zaproxy
CELL <hücre> RUN zaproxy          # BlackArch hücresinde (ZAP 209 MB; Burp 727 MB + Java)
```

### PORT (THORNS → hücre)

`CELL pent PORT 8080` ile hücredeki 8080, THORNS'ta **sadece** `127.0.0.1:8080`
olarak açılır (`podman -p 127.0.0.1:8080:8080`): yerel ağdaki başka cihazlar
erişemez, hücre bu yoldan THORNS'a ulaşamaz. NET açık olmalı; 1024 altı portlar
rootless açılamaz; şimdilik sadece BARE. Örnek: THORNS'taki tarayıcının vekili
`127.0.0.1:8080` → hücredeki ZAP. Hücredeki program `0.0.0.0`'da dinlemeli:
pasta bağlantıyı hücrenin ağ kartına getirir, `localhost`'una değil. ZAP GUI'de
`-host` seçeneğini yok sayar; adresi Options → Network → Local Servers/Proxies'ten
değiştir: ZAP aynı portta adres değişikliğini kabul etmiyor, önce portu `8081`
yap → OK, sonra adres `0.0.0.0`, port `8080` → OK (`0.0.0.0` = hücrenin kendi
ağ alanı, THORNS'un ağı değil).

### WALL'da ağ

| | BARE (pasta) | WALL (krun TSI) |
|---|---|---|
| TCP / HTTPS | ✅ | ✅ |
| DNS | ✅ | ✅ (TCP'ye zorlanır: `use-vc`) |
| ping / ICMP | ✅ | ❌ |
| Ham paket (`nmap -sS`, scapy) | ❌ | ❌ |
| SKIN kuralları (kill switch, WARP) | ✅ | ✅ |

İki zarda da trafik THORNS'ta m-arts (UID 1000) soketlerinden çıkar; SKIN'in
`out` zinciri aynen uygulanır.

Ham paket / Wi-Fi monitör modu araçları THORNS'ta (nixpkgs) ya da VM'de.

## Diskte

```
~/.local/share/cell/<ad>/cell.conf   ayarlar (elle düzenlenebilir)
~/.local/share/cell/<ad>/root/       hücrenin sistemi (kalıcı)
~/.local/share/cell/<ad>/home/       hücrenin ev klasörü (/root)
~/.local/share/cell/<ad>/snaps/      anlık görüntüler (<ad>.tar.zst, sadece sistem)
~/Cells/<ad>/                        SHR paylaşım klasörü + EJECT çıktıları
~/.local/share/applications/cell-<hücre>-<uyg>.desktop   EXPORT kayıtları
```

Her `WAKE` / `RUN`, hücrenin klasöründen (`podman run --rootfs`) o anki
kanallarla taze bir konteyner başlatır: kanal değiştirmek anında olur, `pacman`
ile kurulanlar klasörde kalır.

`CELL NEW` ayna listesinin başına Aachen'i koyar (imajdaki CDN aynası
yavaş kalabiliyor), `pacman.conf`'a `DisableDownloadTimeout` ekler ve paralel
indirmeyi 2'ye indirir (yavaş bağlantıda büyük paketler hattı doldurunca küçük
`.sig` dosyaları 10 sn bayt alamıyor, pacman her şeyi iptal ediyordu),
hücreyi oluşturduktan sonra (NET açıksa) bir kez `pacman -Syu`
çalıştırır (imajda paket veritabanı yoktur) ve `clean` anlık görüntüsünü alır:
`CELL <hücre> RESET clean` ile her zaman ilk temiz hale dönülür.
`BLACKARCH` bitince `blackarch` anlık görüntüsü alınır.

Paylaşım klasörü `~/Cells`, `~/CELL` değil: zsh'in AUTO_CD özelliği `CELL`
yazınca komut yerine aynı adlı klasöre giriyordu.

## Güvenlik notları

- SNAP / RESET / SPLIT / FEED / EJECT / EXPORT hücre **uyurken** çalışır: uyanık bir hücre
  aynı anda bir sembolik bağlantıyı değiştirip THORNS'taki bir dosyaya yönlendiremesin.
- EJECT, hücrenin dışına işaret eden yolları reddeder; içerideki bağlantıları
  bağlantı olarak kopyalar (takip etmez). FEED var olan bir dosyanın üstüne yazmaz.
- BLACKARCH, `strap.sh`'ın SHA1 özetini gösterir; blackarch.org ile karşılaştırıp
  onaylamadan hiçbir şey kurulmaz.
- Her hücreye kendine ait **rastgele** bir `/etc/machine-id` verilir (THORNS'unki
  kopyalanmaz); `etc/` hücre dışına işaret ediyorsa hiçbir şey yazılmaz.
- Yetkiler: `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID SETFCAP SYS_CHROOT`, gerisi kapalı,
  `no-new-privileges` açık. `SETFCAP` pacman'ın dosya yetki etiketlerini yazabilmesi
  için; hücre içinde yetki kazandırmaz.
- TRIM sadece uyuyan hücrelerde çalışır; önbellek yolu hücre dışına işaret ediyorsa
  (sembolik bağlantı) dokunulmaz. Podman'daki taban imaj (~450 MB) silinmez: `NEW` onu kullanır.
- AUR bilinçli olarak yok: CELL'e sadece imzalı depolardan (Arch, BlackArch) paket
  girer. Topluluk paketleri → VM.

## Sınırlar

- WALL hücresine ikinci kabuk açılamaz (microVM'e `exec` yok); uyanıkken `RUN` da yok.
- WALL'a soket geçmez: WIN, AUD, MIC, GPU, CAM, USB sadece BARE'de.
- BARE THORNS çekirdeğini paylaşır: çekirdek açığına karşı korumaz. Şüpheli dosya → VM.
- Ham paket (nmap `-sS`, scapy), Wi-Fi monitör modu hücrede çalışmaz → THORNS / VM.
- Taban imaj şimdilik `docker.io/library/archlinux:latest` (imza/digest doğrulaması sonraki sürümde).
- USB aygıt dosyası (`/dev/bus/usb/..`) kullanıcıya yazılabilir değilse aygıt hücrede salt okunur görünür.
