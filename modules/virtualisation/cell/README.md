# CELL 0.2.1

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
CELL <hücre> FEED <dosya..>       dosyaları hücreye ver (/root)      (PUSH)
CELL <hücre> EJECT <yol..>        hücreden ~/Cells/<hücre>/ altına al (PULL)
CELL <hücre> EXPORT [uyg] [--remove]    uygulamayı KDE menüsüne ekle / listele
CELL <hücre> LIMIT <cpu> <ram_mib>      kaynak sınırı (BARE'de 0 = sınırsız)
CELL <hücre> BLACKARCH            BlackArch deposunu ekle (strap.sh doğrulamalı)
CELL SPLIT <hücre> <yeni>         hücreyi klonla                     (CLONE)
CELL LYSE [no|ad]                 hücreyi yok et (sorar)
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
| `AUD` `MIC` `BUS` | sonraki sürüm | |

X11 kanalı yok (bilinçli). Java GUI'ler (Burp, ZAP, Ghidra) ve ham paket /
Wi-Fi araçları THORNS'ta (nixpkgs) çalıştırılır.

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

`CELL NEW` hücreyi oluşturduktan sonra (NET açıksa) bir kez `pacman -Syu`
çalıştırır (imajda paket veritabanı yoktur) ve `clean` anlık görüntüsünü alır:
`CELL <hücre> RESET clean` ile her zaman ilk temiz hale dönülür.
`BLACKARCH` bitince `blackarch` anlık görüntüsü alınır.

Paylaşım klasörü `~/Cells`, `~/CELL` değil: zsh'in AUTO_CD özelliği `CELL`
yazınca komut yerine aynı adlı klasöre giriyordu.

## Güvenlik notları

- SNAP / RESET / SPLIT / FEED / EJECT hücre **uyurken** çalışır: uyanık bir hücre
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
- AUR bilinçli olarak yok: CELL'e sadece imzalı depolardan (Arch, BlackArch) paket
  girer. Topluluk paketleri → VM.

## Sınırlar

- WALL hücresine ikinci kabuk açılamaz (microVM'e `exec` yok); uyanıkken `RUN` de yok.
- BARE THORNS çekirdeğini paylaşır: çekirdek açığına karşı korumaz. Şüpheli dosya → VM.
- Ham paket (nmap `-sS`, scapy), Wi-Fi monitör modu hücrede çalışmaz → THORNS / VM.
- Taban imaj şimdilik `docker.io/library/archlinux:latest` (imza/digest doğrulaması sonraki sürümde).
- USB aygıt dosyası (`/dev/bus/usb/..`) kullanıcıya yazılabilir değilse aygıt hücrede salt okunur görünür.
