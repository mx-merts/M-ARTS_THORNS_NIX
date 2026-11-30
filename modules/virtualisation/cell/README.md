# CELL 0.1.1

THORNS'un izole hücreleri: kontrolü kullanıcıda olan bir distrobox. Her hücre
**kapalı** başlar; neye erişeceğine (kanallar) sen karar verirsin. Gerçek
`$HOME` asla bağlanmaz.

| Zar | Çalışma zamanı | Çekirdek | Ne için |
|---|---|---|---|
| `BARE` | crun | THORNS ile ortak | Tam hız, pencere, GPU |
| `WALL` | krun (KVM microVM) | Kendi çekirdeği | Daha güçlü izolasyon (0.1: terminal + ağ + paylaşım) |

## Komutlar

```
CELL                          durum tablosu (numaralı)
CELL NEW [ad BARE|WALL KANAL..]  yeni hücre (argümansız: sihirbaz)
CELL WAKE [no|ad]             uyandır + kabuk (uyanık BARE'de ikinci kabuk)
CELL SLEEP [no|ad]            uyut
CELL <hücre> RUN <komut..>    tek komut
CELL <hücre> OPEN|SEAL <KANAL..>  kanal aç / kapat (sonraki uyanışta)
CELL LYSE [no|ad]             hücreyi yok et (sorar)
```

Menüler: ↑↓ (ya da j/k), rakam = o satıra atla, Space = işaretle, Enter, q = vazgeç.
`WAKE` sonrası: Enter = uyan, `e` = sadece bu oturum için kanal değiştir, `s` = değiştir ve kaydet.

## Kanallar

| Kanal | 0.1 | BARE | WALL |
|---|---|---|---|
| `NET` internet (SKIN kuralları geçerli) | ✅ | ✅ | ✅ (DNS TCP'ye zorlanır) |
| `WIN` Wayland pencere + pano | ✅ | ✅ | — |
| `GPU` `/dev/dri` | ✅ | ✅ | — |
| `SHR` `~/Cells/<hücre>` ↔ `/mnt/share` | ✅ | ✅ | ✅ |
| `AUD` `MIC` `CAM` `BUS` `USB` | sonraki sürüm | | |

X11 kanalı yok (bilinçli). Java GUI'ler (Burp, ZAP, Ghidra) ve ham paket /
Wi-Fi araçları THORNS'ta (nixpkgs) çalıştırılır.

## Diskte

```
~/.local/share/cell/<ad>/cell.conf   ayarlar (elle düzenlenebilir)
~/.local/share/cell/<ad>/root/       hücrenin dosya sistemi (kalıcı)
~/.local/share/cell/<ad>/home/       hücrenin ev klasörü (/root)
~/Cells/<ad>/                        SHR açıkken paylaşım klasörü
```

Her `WAKE` / `RUN`, hücrenin klasöründen (`podman run --rootfs`) o anki
kanallarla taze bir konteyner başlatır: kanal değiştirmek anında olur, `pacman`
ile kurulanlar klasörde kalır.

`CELL NEW` hücreyi oluşturduktan sonra (NET açıksa) bir kez `pacman -Syu`
çalıştırır: imajda paket veritabanı yoktur.

Paylaşım klasörü `~/Cells`, `~/CELL` değil: zsh'in AUTO_CD özelliği `CELL`
yazınca komut yerine aynı adlı klasöre giriyordu.

## Sınırlar (0.1)

- WALL hücresine ikinci kabuk açılamaz (microVM'e `exec` yok); uyanıkken `RUN` de yok.
- BARE THORNS çekirdeğini paylaşır: çekirdek açığına karşı korumaz. Şüpheli dosya → VM.
- Ham paket (nmap `-sS`, scapy), Wi-Fi monitör modu hücrede çalışmaz → THORNS / VM.
- Taban imaj şimdilik `docker.io/library/archlinux:latest` (imza/digest doğrulaması sonraki sürümde).
