# M-ARTS THORNS

Flake tabanlı, modüler ve deklaratif bir NixOS yapılandırması. **Taşınabilir bir SSD'den** açılacak şekilde tasarlanmıştır; evde, okulda ya da başka bir bilgisayarda aynı sistem açılır. Ayarlar konularına göre ayrı modüllere bölünmüştür; bir şeyi değiştirmek istediğinizde nereye bakmanız gerektiğini aşağıdaki tablodan hemen bulabilirsiniz.

## Nereye ne yazılır?

| Konu | Nereye yazılır? |
| --- | --- |
| Yeni program/paket kurulumu | `modules/programs/base.nix` |
| Terminal aracı (CLI) | `modules/programs/cli-tools.nix` |
| Kabuk/terminal ayarları | `modules/programs/shell.nix`, `modules/desktop/terminal.nix` (kitty, starship) |
| Neovim (kurulum ve sistem geneli ayarlar) | `modules/programs/neovim.nix` |
| Neovim kişisel ayarları (LazyVim) | `~/.config/nvim` (elle yönetilir; `push.sh` `dotfiles/nvim` altına yedekler) |
| `.jar` dosyası çalıştırma | `modules/programs/jrun.nix` |
| Yerel (native) Linux uygulaması çalıştırma | `modules/programs/lrun.nix` |
| Uygulama (oyun, geliştirme, ofis) | `modules/apps/` altında ilgili dosya |
| Flatpak uygulaması ve sandbox izinleri | `modules/services/flatpak.nix` |
| Kalkansız Lutris (FANG) | `modules/apps/gaming.nix`; kalkanlı olan "Lutris": `modules/services/flatpak.nix` |
| Yeni arka plan servisi | `modules/services/` altına yeni dosya |
| Donanım sorunu (Wi-Fi, ses, GPU) | `modules/hardware/` altında ilgili dosya |
| NVIDIA ayarı (NVIDIA / NVIDIA-L / PRIME) | `modules/hardware/gpu/` (PRIME adresleri: `prime-bus.nix`) |
| Donanım tarayıcı ve parça yönetimi | `modules/hardware/nerv/` (NERV) |
| Bluetooth ayarı | `modules/hardware/bluetooth.nix` |
| USB / kamera / otomatik bağlama | `modules/hardware/peripherals.nix` |
| Casper Excalibur (fan, klavye RGB) | `modules/hardware/excalibur-wmi.nix`, `excalibur-rgb.nix` |
| DNS / gizlilik ayarı | `modules/network/dns.nix`, `privacy.nix` |
| VPN (Proton) / Cloudflare WARP | `modules/network/vpn.nix`, `warp.nix` |
| Kendi tünellerin (Throne: Xray REALITY, AmneziaWG; zapret2) | `modules/network/tunnels.nix` |
| Ağ zarı: SEAL / SEVER / ROT, kill switch, kafe girişi | `modules/network/skin/` (SKIN) |
| WARP'ı/siteyi engelleyen ağı aşma (zapret2 stratejileri) | `modules/network/zap/` (ZAP); `sudo ZAP FIND WARP` tüneli, `sudo ZAP ON SITES` tünelsiz her engelli siteyi açar. Kitap git'e girmez |
| Bilinen ağ (ev: LAN açık kalır) | `sudo SKIN TRUST` (git'e girmez: `/var/lib/skin/known`) |
| Güvenlik duvarı / port açma | `modules/security/firewall.nix` |
| Kernel sertleştirme (sysctl, modül kara listesi) | `modules/security/hardening.nix` |
| Virüs tarama (ClamAV), yanlış alarm listesi | `modules/security/scanning.nix` |
| Firefox politikaları | `modules/security/firefox.nix` |
| Sertifika yönetimi | `modules/security/nocer/` (NOCER) |
| KDE'ye özel ayarlar | `modules/desktop/kde.nix` |
| Canlı duvar kağıdı (video) | `modules/desktop/live-wallpaper.nix` |
| Kullanıcı ayarları | `modules/users/m-arts.nix` |
| Önyükleyici / çekirdek | `modules/core/boot.nix` |
| GRUB teması / menü adları | `modules/desktop/grub-theme.nix`, `modules/core/boot-menu.nix` |
| Sanal makine (virt-manager / libvirt) | `modules/virtualisation/vm.nix` |
| İzole Linux hücresi (CELL) | `modules/virtualisation/cell/` |
| Ağ / makine adı (hostname) | `modules/core/networking.nix` |
| Saat dilimi / dil / klavye | `modules/core/locale.nix` |
| Makineye özel ayar | `hosts/portable/default.nix` içinde `specialisation` |

## Klasör ve dosya yapısı

| Yol | Açıklama |
| --- | --- |
| `flake.nix` | Flake'in giriş noktası; sistem yapılandırmaları (host'lar) burada tanımlanır |
| `flake.lock` | Bağımlılık sürümlerini sabitleyen kilit dosyası |
| `rebuild.sh` | Etkileşimli rebuild betiği |
| `push.sh` | Değişiklikleri GitHub'a yedekleyen betik |
| `hosts/portable/` | Bu makinenin profili ve donanım taraması |
| `modules/core/` | Sistemin iskeleti (`boot`, `boot-menu`, `nix-settings`, `locale`, `networking`, `rebuild`) |
| `modules/network/` | DNS (`dnscrypt-proxy`), Proton VPN, Cloudflare WARP, kendi tünellerin (`tunnels`), gizlilik ve TCP ayarları, SKIN, ZAP |
| `modules/hardware/` | Fiziksel donanım (ses, Bluetooth, çevre birimleri, sensörler, Excalibur sürücüsü, NERV) |
| `modules/hardware/gpu/` | NVIDIA girdileri: ortak ayarlar (`nvidia-common`), yeni kartlar (`nvidia`), eski kartlar (`nvidia-legacy`), bu laptop (`prime`) |
| `modules/security/` | Güvenlik katmanları (aşağıdaki "Güvenlik" bölümüne bakın) |
| `modules/desktop/` | Masaüstü (KDE, Hyprland + Serpantinum), canlı duvar kağıdı, SDDM (Wayland) ve teması, GRUB teması, terminal |
| `modules/services/` | Arka plan servisleri (yazıcı, Flatpak) |
| `modules/programs/` | Amaca göre ayrılmış kullanıcı paketleri (`base`, `shell`, `cli-tools`, `neovim`, `jrun`, `lrun`, `run-shield`) |
| `modules/apps/` | Geliştirme, oyun, ofis, tasarım ve günlük kullanım uygulamaları |
| `modules/users/` | Kullanıcı tanımları |
| `modules/virtualisation/` | Sanal makineler (`vm.nix`: libvirt / virt-manager) ve CELL hücreleri |
| `assets/sddm/pixel-night-city/` | SDDM giriş ekranı teması (`pixel-night-city`) dosyaları |
| `assets/grub/` | GRUB teması fotoğrafı (`thorns.png`) |

## Özel modüller

nixpkgs'ta bulunmayan, bu depo için özel olarak geliştirilmiş modüller:

- **SPINE - güvenlik omurgası (Rust).** `modules/security/spine/` altındadır. LKRG, auditd ve ClamAV'dan gelen olayları toplar, derecelendirir, dört deftere yazar ve bildirir. `HOLD` modunda (varsayılan; bilgisayar hep son kullanılan modla açılır) İndirilenler, Masaüstü ve USB'deki virüslü dosyanın **açılmasını engeller**; hiçbir şeyi silmez, taşımaz, kapatmaz. `SPINE` yazınca rapor verir. `/boot`'ta ve kendiliğinden başlayan şeylerde (otomatik başlatma, kabuk dosyaları, kullanıcı servisleri, `/etc`'nin NixOS'a ait olmayan kısmı) bir şey değişince söyler (`SPINE CHANGES`). Ayrıntılar için [kendi README dosyasına](modules/security/spine/README.md) bakın.
- **NOCER - ağ sertifikası yöneticisi (Rust).** `modules/security/nocer/` altındadır. Okul (MEB) gibi kurumların ağ sertifikalarını rebuild yapmadan açıp kapatır. Kapalı olan her yerden silinir ve silindiği kontrol edilir; açık olan her girişte bildirilir. Ayrıntılar için [kendi README dosyasına](modules/security/nocer/README.md) bakın.
- **NERV - donanım sinir sistemi (Rust).** `modules/hardware/nerv/` altındadır. Açılışta bütün donanımı tarar, sürücüsü eksik parçaları bağlar; girişte hangi GRUB girdisinin uygun olduğunu ve bağlanamayan parçaları bildirir. `NERV` komutu bağlı parçaları listeler, `NERV <PARÇA> <N> ENABLE | DISABLE | INFO | RESET` ile parçalar yönetilir. Ayrıntılar için [kendi README dosyasına](modules/hardware/nerv/README.md) bakın.
- **SKIN - ağ zarı (Rust).** `modules/network/skin/` altındadır. Ağ güvenliğinin beş katmanını (DNS, TUNNEL, KILLSWITCH, LAN, IDENTITY) tek komutla `SEAL` (en güçlü, her açılışta), `SEVER` (başka VPN ve ağ araçları için: WARP kapalı, Firefox ve qBittorrent dahil herkes serbest) ya da `ROT` (son çare, 30 dk) durumuna getirir; `SKIN ROT KS` gibi tek katman da değiştirilebilir. `SKIN LIVE` aynı ekranı canlı gösterir. Kill switch nftables ile ağdan önce kurulur; tünel düşünce ya da DNS susunca bildirim gönderir. Ayrıntılar için [kendi README dosyasına](modules/network/skin/README.md) bakın.
- **ZAP - DPI ile engelleyen ağı aşma aracı (Rust).** `modules/network/zap/` altındadır. Trafiğe bakarak (DPI) engelleyen ağı iki yoldan aşar, işi zapret2 yapar. **WARP:** `sudo ZAP FIND WARP` WARP'ı TCP (MASQUE h2) üzerinden açacak stratejiyi bulur; `sudo ZAP ON` tüneli bu stratejiyle kurar, SKIN **SEAL**'da kalır, yani her şey her zamanki gibi gizli ve Firefox çalışır. **Siteler:** `sudo ZAP ON SITES` arama istemez: engellenen isimleri (site, sayfanın CSS'inin geldiği sunucu, program) kullanırken kendisi öğrenir, engelsiz olana dokunmaz; sayfa bozuksa birkaç kez yenilemek yeter (`ZAP LEARNED`: öğrendikleri). Bunun için SKIN kendiliğinden **SEVER**'a geçer (gerçek IP görünür), `sudo ZAP OFF` SEAL'a döndürür. Yine de açılmayan site için `sudo ZAP FIND <link>` 3-7 strateji bulur. Her açılışta kapalıdır. `sudo ZAP REPORT` ağın neyi nasıl engellediğini söyler (IP mi, isim mi). Ayrıntılar için [kendi README dosyasına](modules/network/zap/README.md) bakın.
- **VEIN - hızlı virüs taraması (Rust).** `modules/security/vein/` altındadır. `VEIN` yazınca ekranı açılır: hedef seçilir, Enter başlatır, `B` taramanın ortasında donanımı sonuna kadar kullandırır (ACCELERATE). Her dosyaya ClamAV, YARA-X ve URLhaus listesi birlikte bakar. Kesin virüsü olduğu yerde kilitler, hiçbir şeyi silmez ya da taşımaz; kararı `VEIN LOG` ekranında sen verirsin. Ayrıntılar için [kendi README dosyasına](modules/security/vein/README.md) bakın.
- **JRUN - `.jar` çalıştırıcı.** `modules/programs/jrun.nix` dosyasındadır. Java `.jar` dosyalarını sorunsuz çalıştırmak için geliştirilmiştir. Varsayılan olarak kalkanlı: ev dizinini görmez (`modules/programs/run-shield.nix`).
- **LRUN - yerel Linux uygulama çalıştırıcı.** `modules/programs/lrun.nix` dosyasındadır. Yerel (native) Linux uygulamalarını ve AppImage'ları sorunsuz çalıştırmak için geliştirilmiştir. JRUN gibi kalkanlı; sadece ELF ve `#!` betiklerini çalıştırır.
- **CELL - izole Linux hücreleri (Rust).** `modules/virtualisation/cell/` altındadır. Rootless podman ile Arch / BlackArch gibi dağıtımları hücre olarak açar: `BARE` (crun) ya da `WALL` (krun mikro-VM). Ses, mikrofon, pencere (Wayland / X11 / Java), port ve ağ izinleri hücre başına ayrı açılır; anlık görüntü (SNAP), sıfırlama (RESET) ve uygulamayı menüye ekleme (EXPORT) vardır. Ayrıntılar için [kendi README dosyasına](modules/virtualisation/cell/README.md) bakın.

## Güvenlik

**Felsefe:** azami koruma, ama günlük kullanıma dokunmadan. Program kurarken, oyun oynarken ya da internette gezinirken araya soru ya da engel girmez. Bunun yerine sistem şüpheli bir şey gördüğünde **SPINE üzerinden bildirim gönderir**; tıpkı Windows Defender gibi "kur ve unut" mantığıyla çalışır. Bu yüzden katmanların çoğu engelleme değil, **tespit ve bildirim** modundadır. İstisna: virüs olduğu bilinen dosya riskli klasörlerde açılamaz (SPINE `HOLD`; kapatmak: `sudo SPINE WATCH`).

| Katman | Ne yapar? | Dosya |
| --- | --- | --- |
| Kernel sertleştirme | Kernel adreslerini gizler; ptrace, BPF, userfaultfd ve perf'i kısıtlar; belleği kullanımda sıfırlar (`init_on_alloc`); eski ağ protokollerini, dosya sistemlerini ve FireWire'ı kapatır | `hardening.nix` |
| LKRG | Çalışan kernel'in ve süreç yetkilerinin bütünlüğünü izler; yetki yükseltme girişimlerini yakalar. **Sadece log modunda** çalışır | `lkrg.nix` |
| SPINE CHANGES | `/boot`'taki ve kendiliğinden başlayan şeylerdeki değişiklikleri yakalar | `spine/`, `auditing.nix` |
| auditd | Kritik dosyalara ve modül yüklemelerine kimin dokunduğunu kaydeder | `auditing.nix` |
| ClamAV | SPINE kapısının ve haftalık taramanın tanığıdır. fangfrisch ile Sanesecurity imzalarını da ekler | `scanning.nix` |
| SPINE kapısı | İndirilenler, Masaüstü ve USB'de bir dosya açılırken tanıklarına bir kez sorar: ClamAV, URLhaus (virüs dağıtan adreslerin listesi, ~66 MB) ve YARA (virüs ailelerini tarif eden kurallar, ~2 MB); ikisi de sadece elle, `rebuild.sh` güncellemesiyle iner. Virüsse ya da içinde böyle bir adres varsa açtırmaz (`Operation not permitted`). Yalnızca şüpheliyse (`fatura.pdf.exe`, indirdiğini çalıştıran betik) açar ama haber verir. Belgeler ve Resimler'deki beş tuzak dosyadan biri değişirse (fidye yazılımı) CRITICAL uyarı verir. `sudo SPINE QUARANTINE <no>` virüsü kilitli bir yere taşır, yanlış alarmsa `RESTORE` geri koyar. `sudo SPINE FIX` açıkken kesin virüs oraya kendiliğinden gider (USB'deki hariç); tuzak dosyayı bozan program da dondurulur (devam: `sudo SPINE THAW <no>`, bitir: `sudo SPINE END <no>`). `sudo SPINE PANIC` içeride bir şey olduğundan şüphelenince her şeyi olduğu yerde tutar (internet kesilir, programlar donar, yeni USB reddedilir; hiçbir şey silinmez); sonra bütün dosyaları okur ve her programı, ona ait her şey temizse açar; bulunan ya da içi görülemeyen (şifreli) dosya varsa kapalı tutar ve sorar. PANIC'i yalnızca `sudo SPINE HOLD` bitirir, yeniden başlatmak ya da SPINE'ı çökertmek bitirmez. zsh'e yapıştırılan bir komut internetten indirip hemen çalıştırıyorsa ya da gizli kod açıyorsa önce sorar. Şüphede ya da arızada dosya açılır, bilgisayar kilitlenmez. 25 MB üstü dosyalar indikten sonra arka planda, parça parça okunur | `spine/` |
| Oyun sandbox'ı | Lutris ve Heroic Flatpak'te ev dizinine erişemez; sadece oyun klasörlerini (`~/OYUNLAR`, `~/GAMES`, `~/Games`), USB'yi ve kendi klasörlerini görür (Lutris ayrıca İndirilenler'i salt okunur). Kalkanın dışında komut çalıştıramazlar (Lutris'in `flatpak-spawn --host` izni kapalı). Bir oyun ya da hileyle gelen token çalıcı Discord, Firefox ve `~/.ssh` dosyalarını göremez | `flatpak.nix` |
| Firefox | Telemetri kapalı, sadece HTTPS, takip koruması, uBlock Origin, Safe Browsing kilitli, punycode adresler açıkça gösterilir, PDF içindeki JavaScript kapalı | `firefox.nix` |
| Ağ | Şifreli ve zararlı alan adı filtreli DNS (Cloudflare Security + Quad9). LLMNR, mDNS ve DHCP'de hostname gönderimi kapalı. Ping'e cevap verilmez. MAC adresi her ağda farklı (Wi-Fi'da her açılışta da yeni) | `network/`, `firewall.nix` |
| SKIN kill switch | Wi-Fi ve Ethernet'ten WARP tünelinin dışına hiçbir şey çıkmaz (WARP'ın kendisi, şifreli DNS ve adres alma hariç). Şifresiz DNS modeme bile gitmez. Bilinmeyen ağda yerel ağa (LAN) sadece modem açık. Ağdan önce kurulur; tünel düşünce ya da DNS susunca bildirim gönderir | `network/skin/` |
| Bellek ve konum | Çöken programların bellek dökümü (core dump) diske yazılmaz; konum servisi (GeoClue) kapalı | `hardening.nix`, `privacy.nix` |
| Sanal makineler | Kullanıcı `libvirtd` grubunda değil (o grup şifresiz root demek); virt-manager bir kez şifre sorar | `vm.nix` |
| sudo-rs | Bellek açısından güvenli, Rust ile yazılmış `sudo` | `hosts/portable/default.nix` |

### Bilerek açık bırakılanlar

- **LRUN ve JRUN varsayılan olarak kalkanlı:** çalıştırılan program ev dizinini görmez, sadece kendi klasörünü ve `~/.local/share/thorns-run/<ad>/` kutusunu görür; oturum D-Bus'ı da gizli (`modules/programs/run-shield.nix`). Ses soketleri (PipeWire / Pulse) kısıtsız verilir: program ses çalar, **mikrofonu da kaydedebilir** (LRUN ile açılan oyunlarda sesli sohbet çalışsın diye; CELL'deki gibi kısıtlı soket yok). `--full` eski davranış (tam ev erişimi), sadece güvenilen dosyalar için. **Terminalden çalıştırılan `wine`, Steam oyunları ve FANG (nixpkgs'in düz Lutris'i, sadece güvenilen oyunlar için)** sandbox dışında, ev dizinini görür: bilinmeyen `.exe` için Lutris/Heroic (Flatpak) ya da CELL, bilinmeyen Linux programı için CELL.
- **Disk şifreleme (LUKS) yok, bilinçli karar.** Değerli kişisel veri bu diskte tutulmuyor ve şifreleme her açılışta zaman alır. Ama şifresiz diskte giriş şifresi dosyaları korumaz: SSD başka bir bilgisayara takılınca bir flash bellek gibi okunur. Disk kaybolur ya da çalınırsa hemen: tarayıcı oturumlarını kapat, GitHub deploy key'ini sil, kayıtlı Wi-Fi şifrelerini değiştir.
- **USBGuard yok.** Sistemin kendi SSD'sini kilitliyordu.
- **SEVER'da tünel yokken herkes gerçek IP ile çıkar, Firefox ve qBittorrent de.** Proton kopunca da böyledir. Tünelsiz çıkmaması istenen program `programs.skin.guarded` listesine yazılır; liste bu bilgisayarda bilerek boş (`hosts/portable`). SKIN tünelin IP'yi gizleyip gizlemediğini bilemez. SEAL'da herkes WARP'tan geçer. Kill switch tek başına kapatılırsa (`sudo SKIN ROT KS`, `sudo SKIN ROT TUN KS`) zamanlayıcı yoktur, kendisi kapanmaz; kapalı kaldıkça bekçi 30 dk sonra, sonra saatte bir `KILLSWITCH STILL OFF` bildirimi gönderir.

### Yanlış alarmlar

Doğrulanmış yanlış alarm imzaları `scanning.nix` içindeki `.ign2` listesine **gerekçesi ve tarihiyle birlikte** eklenir. Bir imzanın yanlış alarm olduğuna karar vermeden önce dosyanın SHA-256 özeti VirusTotal'da kontrol edilir; Steam dosyalarında Steam'in "dosya bütünlüğünü doğrula" seçeneği de kullanılabilir.

### Güvenlik komutları

```bash
SPINE                          # Rapor: ne bulundu, ne durduruldu, ne bekliyor
SPINE THREATS                  # Tehdit defteri (diğerleri: ACTIONS, FLAWS, LOG)
SPINE SHOW 12                  # Tek kaydın ayrıntısı
sudo SPINE ALLOW 12            # Yanlış alarm: bu dosya açılabilsin (geri: DENY 12)
sudo SPINE LOCK dosya          # Tek dosyayı yerinde kilitle, hiçbir program açamaz (geri: UNLOCK dosya; liste: LOCK)
sudo SPINE PANIC               # Her şeyi olduğu yerde dondur (geri: sudo SPINE HOLD; önce dene: SPINE PANIC TEST)
sudo SPINE WATCH               # Engellemeyi bırak, sadece haber ver (geri: sudo SPINE HOLD)
sudo SPINE CHANGES             # /boot'ta ve kendiliğinden başlayanlarda ne değişti?
sudo SPINE ACCEPT              # Gösterilen değişiklikleri ben yaptım (bir kısmı: ACCEPT 1 2)
VEIN                           # Tarama ekranı: hedef, hariç tutulanlar, donanım
VEIN SPOT dosya                # Tek dosya ya da klasörü hemen tara (FULL, ROOT, HOME, BOOT da olur)
VEIN LOG                       # Ne bulundu: kilitle, aç, sil, hariç tut
SKIN                           # Ağ zarı: beş katmanın durumu (SKIN <KATMAN>: ayrıntı)
sudo SKIN SEVER                # Başka VPN ve araçlar: WARP kapanır, herkes serbest (gerçek IP)
sudo SKIN LOGIN                # SEVER'dayken: kafe/otel giriş sayfası (sonra: sudo SKIN SEAL)
SKIN HELD                      # Neler tutuldu
sudo ZAP FIND WARP             # WARP'ı engelleyen ağda WARP'ı açacak stratejiyi bul
sudo ZAP ON                    # WARP kitaptaysa tüneli (gizli), değilse siteleri aç (geri: ZAP OFF)
sudo ZAP ON SITES              # Tünelsiz, gerçek IP ile: engelli her şeyi öğrenerek aç (geri: ZAP OFF)
sudo ZAP FIND <link>           # Bununla da açılmayan site için strateji bul
sudo SKIN ROT KS               # Acil: kill switch'i kapat (geri: sudo SKIN SEAL KS)
```

## Ağ: DNS, WARP ve Proton

- **DNS:** Tek DNS otoritesi `dnscrypt-proxy` (`dns.nix`). Sorgular şifreli gider ve zararlı alan adları filtrelenir.
- **Cloudflare WARP (`warp.nix`):** **Her açılışta kendiliğinden bağlanır.** Modem, okul ağı ve internet sağlayıcı hangi sitelere girildiğini göremez; sağlayıcı yasakları aşılır. `tunnel_only` modunda çalıştığı için DNS'e dokunmaz; DNS yine `dnscrypt-proxy`'den geçer. Konum Türkiye görünmeye devam eder; WARP bir gizlilik VPN'i değildir. Hız kaybı yaklaşık %15-20 (16.3 → 13.5 Mbit/s ölçüldü). SKIN'in kill switch'i açıkken trafik **sadece** WARP'tan çıkar.
  - Geçici kapatmak için: `sudo SKIN ROT TUN KS` (tünel ve kill switch birlikte; geri: `sudo SKIN SEAL`). **`warp-cli disconnect` tek başına interneti keser:** kill switch tünelin dışını tutar.
  - Durum: `SKIN TUN` ya da `warp-cli status`
- **Proton VPN (`vpn.nix`):** Ülke seçimi ve gerçek gizlilik için (sürüm 4.19). Ayarlarda **Use Proton protocols** işaretliyken protokoller **Smart**, **Wireguard UDP**, **Wireguard TCP** ve **Stealth**: Smart, engelsiz ağda en hızlısını seçer, engel varsa Stealth'e (WireGuard'ı TLS içine saran, engellenmesi zor protokol) geçer. Proton protocols, NetworkManager eklentisi `nm-protun` ile çalışır; eklenti `vpn.nix`'te `networking.networkmanager.plugins` ile kayıtlıdır. **WARP ile aynı anda açılmaz:** `sudo SKIN SEVER` → Proton'u bağla. SKIN SEVER'da WARP'ı kapatır ve hiçbir aracın yoluna karışmaz (0.4.0). İşin bitince `sudo SKIN SEAL` Proton'u da kapatır.
- **SKIN (`skin/`):** Ağ güvenliğinin beş katmanını (DNS, TUNNEL, KILLSWITCH, LAN, IDENTITY) birlikte yönetir. Kafe ya da otel giriş sayfası: `sudo SKIN SEVER` → `sudo SKIN LOGIN` → giriş yap → `sudo SKIN SEAL`. WARP'ın çalışmadığı ağda: `sudo SKIN ROT TUN KS`. Ayrıntılar: [SKIN README](modules/network/skin/README.md).

## Specialisation'lar

Specialisation'lar, NixOS'un `specialisation` özelliğiyle oluşturulan alternatif sistem sürümleridir. Önyükleme menüsünden (GRUB) seçilirler.

Amaç, sistemin takıldığı her makineye uyum sağlaması. Linux çekirdeği donanımın büyük kısmını kendisi tanır; tek seçilmesi gereken şey ekran kartı sürücüsüdür, çünkü NVIDIA'nın kapalı sürücüsü açık kaynak sürücüyle aynı anda çalışamaz ve kart nesline göre farklı sürücü ister. Bu yüzden GRUB'da dört girdi var; hepsi hem masaüstü hem laptop için:

| Girdi | Ne zaman seçilir | Sürücü |
| --- | --- | --- |
| **DESK** | Intel / AMD ekran kartlı ve NVIDIA'sız her makine. NVIDIA'lı makinede de açılır (açık kaynak nouveau ile, düşük performans) | Çekirdek içi |
| **NVIDIA** | RTX 20 / GTX 16 (Turing, 2018) ve sonrası, RTX 50 dahil | nixpkgs'in kararlı (production) sürücüsü, açık modül (Aralık 2026: 620) |
| **NVIDIA-L** | GTX 900 / GTX 1000 (Maxwell 2014, Pascal 2016) ve Volta | 580 (LTSB, Ağustos 2028'e kadar), kapalı modül |
| **PRIME** | Yalnızca bu laptop (RTX 4050 Max-Q + Raptor Lake-P): NVIDIA girdisi + bu makinenin `busId`'leri | NVIDIA ile aynı |

- **Hangisini seçeceğini bilmiyorsan** DESK ile aç: NERV ekran kartına bakıp girişte doğru girdiyi söyler (`NVIDIA PASCAL DETECTED ── NVIDIA-L RECOMMENDED`). Terminalde `NERV GPU` aynı öneriyi gösterir.
- **DESK** ana yapılandırmanın kendisidir, specialisation değildir.
- **RTX 50 serisi NVIDIA-L ile çalışmaz** (Blackwell yalnızca açık modülle çalışır); GTX 900/1000 de NVIDIA ile çalışmaz (açık modülü desteklemez).
- **Laptoplarda** (NVIDIA ve NVIDIA-L): ekranı iGPU sürer, NVIDIA kartı boştayken uyur. Bir programı NVIDIA'da çalıştırmak için `nvidia-offload <program>`; Steam'de oyunun başlatma seçeneği `nvidia-offload %command%`.
- **Giriş ekranı (SDDM) Wayland'de** çalışır (KWin); ekran kartı düzenine kendisi uyum sağlar.
- Açık modülde `nvidia_uvm` (Flatpak oyunlarının Vulkan'ı için) NixOS'un NVIDIA modülü tarafından açılışta yüklenir.

> **Uyarı:** `nixos-rebuild switch --specialisation ...` **kullanmayın.** Bu komut GRUB'u specialisation'ın kendi yapılandırmasından kurar ve menüdeki diğer girdileri siler. `rebuild.sh` bunun yerine GRUB'u her zaman ana yapılandırmadan kurar (`boot`), seçilen specialisation'ı ise çalışan oturuma `test` ile uygular.

## Kısa komutlar

Aşağıdaki komutlar, deponun `/etc/nixos` altında bulunduğunu varsayar.

```bash
# Yeniden derleme ve uygulama (etkileşimli)
sudo /etc/nixos/rebuild.sh

# Değişiklikleri GitHub'a yedekleme
sudo /etc/nixos/push.sh

# Aynı işlem, kendi commit mesajınızla
sudo /etc/nixos/push.sh "commit mesajı"

# Sisteme kurulu bir paketin sürümü (flake.lock'taki nixpkgs'e göre)
sudo nix eval --impure --raw /etc/nixos#nixosConfigurations.portable.pkgs.proton-vpn.version; echo
```

- **`rebuild.sh`** başta tek bir ekran gösterir, sonda bir kez sorar (ayrıntılar aşağıda).
- **`push.sh`** tüm değişiklikleri ekler (`add`), commit'ler ve GitHub'a gönderir (`push`). Henüz gönderilmemiş commit'ler varsa onları da gönderir. Yapılacak bir şey yoksa işlemi atlar.

> **Not:** Bu depo GitHub'a, sadece bu repoya erişimi olan bir **deploy key** ile (`/root/.ssh/`) bağlanır. Bu yüzden git komutları `sudo` ile çalıştırılmalıdır. Anahtarın sadece yorumunu değiştirmek için `ssh-keygen -c -C "yeni yorum" -f <dosya>` kullanın; anahtarı yeniden üretirseniz yeni anahtarı GitHub'a da eklemeniz gerekir.

> **Not:** Sistem her zaman `rebuild.sh` ile güncellenir. `nh` kurulu (paket arama, eski nesilleri temizleme gibi işler için), ama **`nh os switch` / `nh os boot` kullanmayın:** sayacı, `flake.lock` yedeğini, 3. parti girdi incelemesini, WARP duraklatmayı ve SPINE'ın `/boot` kaydını atlar. GRUB'da `DEV` adlı bir girdi çıkar, SPINE bir sonraki bakışında `/boot` için yanlış alarm verir.

> **Not:** Neovim ayarları (`~/.config/nvim`, LazyVim) için rebuild gerekmez; `sudo /etc/nixos/push.sh` onları `dotfiles/nvim` altına yedekler. Rebuild yalnızca sistem paketleri (`neovim.nix`) için gerekir.

## Rebuild akışı

Başta tek bir ekran çıkar, orada seçilir; sonra başında beklemek gerekmez. Sonda bir kez `INSTALL ?` sorulur. Her soruda ses çalar ve terminal penceresi öne gelir (KDE). Her yerde yalnızca Enter'a basmak "hayır" anlamına gelir.

```
  1  UPDATE      ON
  2  WARP        OFF DURING THE UPDATE
  3  INSTALL TO  PRIME
  4  PUSH        ON

 Y START    1-4 CHANGE    ENTER QUIT
```

1. **Ekrandan önce:** Rebuild kilidi alınır (aynı anda iki rebuild çalışmasın diye). Tüm değişiklikler (yeni dosyalar dahil) `git add -A` ile eklenir; flake'ler yalnızca git'in bildiği dosyaları görür. SPINE `/boot`'u kontrol eder; rebuild dışında değişmişse sorar.
2. **`UPDATE`:** Bütün flake girdileri, Flatpak uygulamaları ve SPINE'ın listeleri (URLhaus 1 günden eskiyse, YARA yeni sürüm varsa) güncellenir. nixpkgs dışındaki girdiler (Serpantinum, nix-flatpak, Excalibur sürücüsü, GRUB teması; kodları root olarak ya da çekirdekte çalışır) değiştiyse eski → yeni commit ve GitHub karşılaştırma bağlantısıyla listelenir ve sorulur; Enter derseniz onlar eski sürümde kalır, nixpkgs yine güncellenir. Güncelleme kurulmazsa (derleme başarısız olursa, iptal ederseniz, Ctrl+C'ye basarsanız ya da terminal kapanırsa) `flake.lock` kendiliğinden eski haline döner.
3. **`WARP`:** Güncelleme boyunca WARP ile kill switch kapatılsın mı. WARP üzerinden büyük indirmeler yavaş; Nix her dosyanın hash'ini doğruladığı için güvenlik kaybı yok, sadece hangi sunuculara (cache.nixos.org, GitHub, crates.io) bağlanıldığı görünür. Betik nasıl biterse bitsin ikisi sonunda geri açılır (`SKIN SEAL TUN KS`).
4. **Derleme (`dry-activate`):** Yapılandırma tamamen derlenir, **hiçbir şey uygulanmaz**. Yeni sürümler derlenmezse bozuk paketlerin adı yazılır (`BROKEN`), `flake.lock` eski haline döner ve kendi değişiklikleriniz aynı çalıştırmada eski sürümlerle derlenir. O da başarısız olursa hatanın son satırları gösterilir, hiçbir şey kurulmaz ve gönderilmez.
5. **`INSTALL ?`:** `y` derseniz GRUB her zaman ana yapılandırmadan kurulur ve SPINE `/boot`'ta rebuild'in yaptığını kabul eder (çekirdekler Nix'teki asıllarıyla karşılaştırılır; önceden değişmiş ve hâlâ öyle olan dosya listede kalır); sonra `INSTALL TO` satırındaki hedef (DESK, NVIDIA, NVIDIA-L, PRIME; başta şu an açık olan seçilidir) çalışan oturuma uygulanır. `GRUB ONLY` seçiliyse bir sonraki açılışta uygulanır.
6. **`PUSH`:** Değişiklikler GitHub'a gönderilir (mesaj: tarih ve saat; kendi mesajınız için `sudo /etc/nixos/rebuild.sh -m "mesaj"`).

Nix'in ve diğerlerinin bütün çıktısı `/var/log/thorns-rebuild.log` dosyasındadır (bir önceki çalıştırma: `.1`).

### Önemli notlar

- Sayaç (`.rebuild-count`) yalnızca yeni nesil GRUB'a kurulduğunda artar. Başarısız veya yarıda bırakılan denemeler numara harcamaz.
- Yeni nesil GRUB'a kurulduktan sonra canlı geçiş yarıda kalsa bile (Ctrl+C ya da terminal kapanması) sayaç, `flake.lock` ve SPINE'ın `/boot` kaydı o nesle göre kalır: GRUB'daki nesil, repodaki `flake.lock`'tan derlenmiş olandır. Yeniden başlatınca yeni nesil açılır.
- GRUB girdileri, `NIXOS_LABEL_VERSION` sayesinde `T-113` gibi sade adlar alır. `nixos-rebuild`'in varsayılan tarih yer tutucusu (`1970-01-01`) görünmez.
- **Sistem kararlı dalda (`nixos-26.11`, 2 Ocak 2027'ye kadar `nixos-unstable`):** güncellemede çoğunlukla düzeltme ve güvenlik yaması gelir. **Destek 30 Haziran 2027'de biter**, sonrası güvenlik güncellemesi almaz. Yeni dal (`nixos-27.05`) Mayıs 2027 sonunda bekleniyor; geçiş için `flake.nix`'teki dal adı değiştirilir, `rebuild.sh` `UPDATE ON` ile çalıştırılır. `system.stateVersion` değiştirilmez.
- Rebuild başarısız olursa `push` atlanır; böylece bozuk bir yapılandırma GitHub'a yedeklenmez.
- `push` sırasında GitHub tarafında geçici bir hata olursa (örneğin `fatal error in commit_refs`) commit'ler yerelde güvende kalır. `push.sh` bir sonraki çalıştırmada bekleyen commit'leri kendiliğinden gönderir.
- `.rebuild-count` git tarafından **takip edilmez**; her başarılı rebuild'de değiştiği için gereksiz commit'lere yol açardı. İlk kurulumda bu dosya yoksa `rebuild.sh` sayacı `0` kabul eder.

## Otomatik bakım

| Ne | Ne zaman | Not |
| --- | --- | --- |
| Güncelleme | Sadece elle | `rebuild.sh` ekranında `UPDATE ON`. Otomatik haftalık güncelleme 29 Kasım 2026'da kaldırıldı: açılışta kaçırılan güncellemeyi başlatıp kullanırken RAM'i dolduruyordu |
| fangfrisch (ek ClamAV imzaları) | Saatlik | |
| URLhaus listesi (SPINE) | Sadece elle | `rebuild.sh` güncellemesiyle (liste 1 günden eskiyse) ya da `sudo systemctl start thorns-urlhaus`. Anahtar `/var/lib/secrets/urlhaus.key` (repoda değil) |
| YARA kuralları (SPINE) | Sadece elle | `rebuild.sh` güncellemesiyle ya da `sudo systemctl start thorns-yara` |
| SPINE CHANGES | Her açılışta ve günlük | Hafif: sadece `/boot` ve kendiliğinden başlayan şeyler |
| SPINE bütün dosyaları okur (`spine-scan-all`) | Pazar 14:00 | Hiçbir klasör ya da boyut atlanmaz; yalnızca haber verir. İlk sefer saatler sürer |
| Lynis denetimi | Pazar 14:30 | Sadece log tutar |
| Nix çöp toplama (`nix-gc`) | Pazar 15:00 | 14 günden eski sistem sürümlerini siler, ama en yeni 10 tanesi (GRUB'un gösterdiği kadar) her zaman kalır |
| Nix store bütünlük kontrolü | Ayın ilk Pazarı 15:30 | Bütün `/nix/store`'u okur |
| SKIN bekçisi (`skin-watch`) | Sürekli (bir şey değişince uyanır, en geç 15 sn) | Kill switch kurallarını durumla eşit tutar, SEAL'da WARP'ı yeniden bağlar, SEVER'da hangi tünelin çalıştığını ve koruma dışında kalan programı bildirir, ROT zamanlayıcısını işletir, tüneli ve DNS'i izler, elle kapatılan kill switch'i hatırlatır |
| NERV açılış taraması (`nerv-boot`) | Her açılış | Sürücüsü eksik parçaları bağlar, girişte uygun GRUB girdisini bildirir |
| NERV ağ kartı kurtarma (`nerv-rescue`) | Her açılış | Takılı açılan ethernet kartını (link var, hiç paket gelmiyor) bir kez sıfırlar, girişte haber verir |

**Pazar kuralı:** haftalık ve aylık işler Pazar evde çalışır. Pazar saatinde bilgisayar kapalıysa ve aynı gün sonra açılırsa iş yine yapılır; Pazartesi'ye sarkarsa **atlanır** (birim "skipped" görünür, hata değil) ve bir sonraki Pazar yapılır. Böylece okul bilgisayarında hiçbir bakım işi çalışmaz.

**Kaynak önceliği:** bakım işlerinin hepsi en düşük CPU ve disk önceliğinde çalışır (`Nice=19`, IO `idle`); dosya okuyanların önbelleğine tavan var (`MemoryHigh`). Derlemeler ve indirmeler (`nix-daemon`) `batch` CPU ve `idle` disk önceliğinde: rebuild sırasında oyun ve tarayıcı akıcı kalır. Sistem günlüğü en fazla 500 MB.

## Bilinen tuzaklar ve çözümleri

- **SSD rebuild sırasında koptu, depoda 0 baytlık paketler kaldı (21 Aralık 2026):** Nix son yazılan paketleri diske inmeden "geçerli" diye kaydetmişti. `nix-settings.nix`: `fsync-store-paths` açık, paket artık diske yazılmadan kaydedilmiyor. Kopma yine olursa rebuild'den önce tara: `sudo nix-store --verify --check-contents` (`was modified` = bozuk). Bozuk paketleri hiçbir nesil kullanmıyorsa `sudo nix-store --gc` onları siler, nesillere dokunmaz.
- **LKRG ve modül yükleme yarışı:** LKRG kendini kurarken (~1 sn) çekirdeğe yeni modül yüklenemiyor, o an yüklenen modüller düşüyor. `systemd-modules-load` ile aynı anda yüklenince `nvidia_uvm` ve `kvm_intel` `Interrupted system call` ile düştü; okul bilgisayarında (ThinkCentre M920s) SOF ses sürücüsünün ses çiplerinin sürücülerini istediği ana denk geldi (`codec probe error, ret: -2`), ses kartı hiç oluşmadı. `lkrg.nix`: LKRG artık açılıştan 30 sn sonra, udev kuyruğu boşalınca bir zamanlayıcıyla yüklenir (açılışı geciktirmez). Yine olursa: `sudo NERV AUD 1 RESET`.
- **Flatpak oyunları NVIDIA'da açılmıyor (`vr -3`):** `nvidia_uvm` yüklü değilse Vulkan aygıtı oluşturulamaz. Flatpak bu modülü kendisi yükleyemediği için modül açılışta yüklenir (açık modülde NixOS'un NVIDIA modülü bunu kendisi yapar; kapalı modülde `nvidia` yüklenince otomatik gelir).
- **Flatpak'te HTTPS indirmeleri takılıyor:** `SSL_CERT_FILE` değişkeni `/run/nocer-ca-bundle.crt` dosyasını gösteriyor, ama `/run` Flatpak'in içinden görünmüyor. Bu yüzden dosya bütün Flatpak uygulamalarına salt okunur olarak açılır (`flatpak.nix`, genel izin; Heroic'in izinleri sıfırlandığı için orada ayrıca).
- **Flatpak izinleri ancak uygulama yeniden başlayınca geçerli olur:** önce `flatpak kill <uygulama>`. Kullanıcı seviyesindeki geçici izinleri temizlemek için `flatpak override --user --reset <uygulama>`.
- **`!home` dar izinleri kapatmaz:** Flatpak'te bir izni kaldırmak, manifestin ayrıca verdiği daha dar yolları (`~/.steam`, `~/.local/share/applications` gibi) kaldırmaz. Heroic bu yüzden `!host:reset` ile başlar (bütün dosya izinleri sıfırlanır, sonra sadece gerekenler açılır); Lutris'in manifesti zaten dar. Gerçek izinler: `flatpak info --show-permissions <uygulama>`.
- **`flatpak.nix`'ten silinen bir izin geri gelmez:** nix-flatpak ayarları birleştirerek yazar; Nix'ten kaldırılan ayar `/var/lib/flatpak/overrides/<uygulama>` dosyasında kalır, önceki nesle dönmek de onu değiştirmez. Uygulamanın kendi izinlerine dönmek için `sudo flatpak override --reset <uygulama>` (sonraki rebuild Nix'teki ayarları yeniden yazar).
- **`RUNTIME_DIRECTORY` ve warp-cli:** systemd, `RuntimeDirectory=` kullanan bir servise `RUNTIME_DIRECTORY` değişkenini verir; bu değişken servisin çalıştırdığı komutlara da geçer. `warp-cli` onu WARP servisinin soket dizini sanıp "Maybe the daemon is not running?" diyor. SKIN'in bekçisi bu yüzden WARP'ı hep kopuk sanıyordu (SKIN 0.0.4'te düzeldi: SKIN çalıştırdığı her komuttan `RUNTIME_DIRECTORY` ve `STATE_DIRECTORY`'yi siler). Başka araç çağıran yeni bir serviste de aynı şeye dikkat.
- **WARP'ın gerçek uç noktası belgelerde yok:** ücretsiz WARP (MASQUE) `162.159.198.x:443`'e bağlanıyor; Cloudflare'in güvenlik duvarı belgesi Zero Trust'a göre yazıldığı için bu aralığı listelemiyor. Kill switch'e uç nokta eklerken gerçek bağlantıya bakın: `sudo ss -tunap | grep warp-svc`. WARP bağlanmadan önce `162.159.137.65`, `104.24.0.1` ve `172.64.1.0` adreslerine 80. porttan bağlantı kontrolü yapıyor; kill switch bunları tutunca açılışta "Status update: Unable" deyip vazgeçebiliyordu (SKIN 0.0.7'de izinli). Kill switch'in tuttuğu her şey: `sudo journalctl -k -g skin-ks`.
- **DNS, `Domains=~.`'ye rağmen modeme de gidiyordu:** NetworkManager her kartı resolved'da DNS "varsayılan yolu" yapıyor (`resolvectl status`: `Default Route: yes`, modemin DNS sunucularıyla). resolved da sorguları dnscrypt'in (127.0.0.1) yanında modemin şifresiz DNS'ine gönderiyordu; kill switch açıkken tutuluyor (`skin-ks ... UID=153 DPT=53`), kapalıyken (ör. Proton'a geçerken) sızıyordu. SKIN 0.0.8'den beri kartların varsayılan yolu kapalı (`resolvectl default-route <arayüz> false`). **Kill switch de bunu tam tutmuyordu:** modeme her port açıktı, DNS sunucusu modemin kendisiyse sorgu şifresiz çıkabiliyordu. SKIN 0.3.0'dan beri 53 ve 853. portlar tünelin dışına kapalı (yalnız şifreli DNS sunucuları hariç), kural modem kuralından önce gelir.
- **Açılışta WARP takılıyor, kill switch interneti tutuyor:** `warp-svc` ağ gelmeden başlayınca "Connection failed to start error=NoNetwork" deyip takılı kalabiliyordu (`warp-cli` cevap vermiyor). `warp.nix`: WARP artık `network-online.target`'tan sonra başlar; SKIN 0.0.9'dan beri bekçi WARP 30 sn bağlanmazsa onu bir kez kesip yeniden bağlar (`TUNNEL KICKED`). Elle: `sudo SKIN ROT` → `sudo SKIN SEAL`.
- **GitHub istek sınırı (WARP üzerinden):** WARP'ın paylaşılan IP'si GitHub API sınırına takılabiliyor (`API rate limit exceeded ... using cached version`). `nix flake update` bu durumda önbellekteki sürümle devam edebilir; güncelleme beklenen sürümü getirmediyse sebep bu olabilir.
- **Haftalık işler okul bilgisayarında çalışıyordu:** systemd'de `weekly` Pazartesi 00:00 demek; bilgisayar o saatte kapalı olduğu için `Persistent=true` kaçırılan işi Pazartesi ilk açılışta (okulda) çalıştırıyordu. Bakım işleri artık Pazar öğleden sonra; Pazartesi'ye sarkan iş `ExecCondition` ile atlanır. Zamanlamaları görmek için: `systemctl list-timers`.
- **Açılış ClamAV'ı bekliyordu:** nixpkgs'in modülü `clamd`'yi imza güncellemesinin (`freshclam`, açılışta internetten indirme) bitmesine sıralıyor, açılış hedefi de `clamd`'yi bekliyordu: ~30 sn. `scanning.nix`: `clamd` artık diskteki imzalarla hemen başlar, güncelleme arka planda sürer. Açılışı ölçmek: `systemd-analyze critical-chain`.
- **Ethernet bazı açılışlarda IP alamıyor:** MAC her açılışta değişince modemin DHCP'si her seferinde yeni bir cihaz görüyordu; bazı açılışlarda 45 sn cevap vermedi, NetworkManager vazgeçti (reboot = yeni MAC = bazen düzeliyordu). `privacy.nix`: ethernet MAC'i artık ağ başına farklı ama açılıştan açılışa sabit (Wi-Fi'da her açılış yeni kalır); NetworkManager başarısız bağlantıyı denemeye devam eder; DHCP adımları günlüğe yazılır.
- **Açılış bazen 15 sn fazla sürüyor (`psmouse serio1: Failed to enable mouse`):** çekirdek, bu laptopta boş olan PS/2 fare girişini yokluyor ve bazı açılışlarda zaman aşımını bekliyordu; NVIDIA modülü bu yoklamanın bitmesini beklediği için `systemd-modules-load` 18 sn sürüyordu. Touchpad I2C'de olduğu için PRIME girdisinde `i8042.noaux` (sadece PRIME: touchpad'i PS/2 olan bir laptopta bu ayar touchpad'i kapatırdı).
- **Başka bilgisayarda `libvirtd` açılmıyor (`status=243/CREDENTIALS`, `Key most likely does not belong to this TPM`):** libvirt 12.x gizli bilgi şifreleme anahtarını varsayılan olarak makinenin TPM çipine mühürlüyordu; laptopta üretilen anahtar okul bilgisayarında açılamadı. `vm.nix` yeni anahtarı sadece SSD'deki host anahtarıyla şifreletir (`--with-key=host`). Eski (TPM'li) anahtarı bir kez değiştirmek: `sudo mv /var/lib/libvirt/secrets/secrets-encryption-key{,.tpm-eski} && sudo systemctl restart virt-secret-init-encryption libvirtd`. Bunu yapmadan önce `/var/lib/libvirt/secrets/` içinde anahtardan başka dosya olmadığından emin ol (libvirt'te saklanan secret yoksa kaybolan bir şey yok).
- **Saat açılışta 3 saat ileri (Windows'lu makinelerde):** Windows donanım saatini (RTC) yerel saatle tutar; `locale.nix` THORNS'u da yerel saate ayarlar (`time.hardwareClockInLocalTime`). systemd düzeltmeyi açılışta uyguluyor ama RTC sürücüsü (`rtc_cmos`) bu çekirdekte modül, yarım saniye sonra yüklenip saati UTC sanarak yeniden kuruyordu (`journalctl -b | grep -iE 'localtime|setting system clock'`). `thorns-rtc-local` servisi `rtc0` gelince RTC'yi yerel saat olarak yeniden okur. RTC'de eski UTC değeri kalmışsa (yerel saate geçmeden önce Linux yazmıştı) saat bu sefer 3 saat **geri** başlar ve kendiliğinden düzelmez: systemd yerel saat ayarında RTC'ye bilerek yazmaz. O makinede bir kez: `sudo hwclock --systohc --localtime --noadjfile` (NTP senkronken). Servis yalnızca açılışta çalışır, rebuild'de yeniden başlamaz.
- **Uykuda LKRG alarmı (`Stack base invalid ... systemd-sleep`):** yanlış alarm. Çekirdek S3 uykusuna girerken `systemd-sleep`'in yığın adresini geçici bir yığına çevirir, LKRG bunu saldırı sanır. SPINE 0.2.3 bu mesajları yalnızca uyku girişi ile çıkışı arasında "bilgi" sayar (`spine log`), başka her alarm kritik kalır.
- **Dosya açılmıyor, `Operation not permitted`:** Önce `sudo SPINE LOCK` ile kilitli mi diye bak (kaldır: `sudo SPINE UNLOCK <dosya>`). Değilse SPINE onu virüs sayıyor. `SPINE` yaz, numarasına bak: `SPINE SHOW <no>`. Yanlış alarmsa `sudo SPINE ALLOW <no>`; acil çıkış `sudo SPINE WATCH`, o da olmazsa `sudo systemctl stop spine-gate`.
- **WARP'ın günlüğü nerede?** Ayrı: `sudo journalctl --namespace=warp` (`warp.nix`, 50 MB). Ana günlüğü günde ~50 bin satırla dolduruyordu.
- **Proton'da Stealth / Smart görünmüyor:** Proton protocols, NetworkManager eklentisi `nm-protun` ister; nixpkgs eklentiyi pakete koyar ama kaydetmez. `vpn.nix`: `networking.networkmanager.plugins = [ pkgs.python3Packages.proton-vpn-api-core ];` Ardından uygulamada **Use Proton protocols** işaretlenir.
- **Proton protocols `wg show`'da görünmez:** bağlantı kernel WireGuard değil, kullanıcı alanında çalışan bir tun aygıtı (`proton0`). SKIN 0.4.0'a kadar VPN'leri tek tek tanımaya çalışıyordu (sunucu adresi, uygulama, NetworkManager) ve her yeni araçta takılıyordu; artık SEVER'da kimseyi tanıması gerekmiyor, yalnız korunan programlar tutulur. Kill switch'in neyi tuttuğu: `sudo journalctl -k -g skin-ks`.
- **Tünel açılıp kapanınca internet ölüyor, WARP 15 sn'de bağlanmıyor:** `dnscrypt-proxy` sunucularına açtığı bağlantıları saklar. İnternetin yolu değişince (WARP ya da Proton gelince, gidince) bunlar eski adreste kalır, cevap gelmez ve isim soruları zaman aşımına düşer. WARP da bağlanırken önce isim sorduğu için takılır (`Tunnel trace failed ... TimedOut`). SKIN 0.4.1'den beri yol değişince yalnız bu ölü bağlantıları keser (`ss -K`); dnscrypt yeniden başlamaz, önbelleği kalır. Yine olursa: `SKIN LOG` ve `sudo journalctl --namespace=warp --since "-5 min"`.
- **ROT'tan SEAL'a dönünce WARP kopuyordu:** MAC maskeleme ağı yeniden bağlar ve SKIN 0.4.0'a kadar en son yapılırdı, yani yeni kurulan WARP'ı koparırdı. Artık önce o yapılır.

## Yeni bir host eklemek

1. `hosts/<isim>/` klasörünü oluşturun ve içine `default.nix` ile `hardware-configuration.nix` dosyalarını ekleyin.
2. `flake.nix` içine bu host'u `nixosConfigurations.<isim>` olarak ekleyin.

## Başka bir diske veya makineye taşıma

`hardware-configuration.nix` diskleri UUID ile değil **etiketle** bulur (`THORNS-ROOT`, `THORNS-BOOT`). Yeni diskte bölümlere aynı etiketleri verirseniz dosyayı değiştirmeniz gerekmez. Farklı etiket kullanacaksanız:

1. `nixos-generate-config --root /mnt` komutuyla yeni bir `hardware-configuration.nix` üretin.
2. Eski dosyayı bununla değiştirin.
3. `rebuild.sh` ile yeni yapılandırmayı uygulayın.

`modules/` klasörüne hiç dokunmanız gerekmez; taşıma yalnızca `hosts/` düzeyinde yapılır. WARP kaydı ve modu yeni kurulumda kendiliğinden yapılır.

SKIN'in bilinen ağ listesi (`/var/lib/skin/known`) git'te olmadığı için taşınmaz: yeni kurulumda evde bir kez `sudo SKIN TRUST`.

## Henüz deklaratif olmayan kısımlar

Aşağıdakiler şu an `~/.config` altında elle yönetiliyor:

- KDE Plasma görsel ayarları (tema, simgeler, panel düzeni, kısayollar)
- Hyprland kullanıcı ayarları (`~/.config/hypr/hyprland.conf`; ilk rebuild'de bir başlangıç dosyası kopyalanır)

İleride Home Manager ve plasma-manager entegrasyonuyla bunlar da deklaratif olarak yönetilecek.

## Canlı duvar kağıdı

Masaüstüne sağ tık > Masaüstü ve Duvar Kağıdı > Duvar kağıdı türü > **Smart Video Wallpaper Reborn**, sonra video dosyası eklenir. Kilit ekranı için: Sistem Ayarları > Ekran Kilitleme > Görünüm.

Bir video masaüstünü çökertirse: `Ctrl+Alt+F3`, giriş yapın, videoyu ayardan çıkarın ve yeniden başlatın:

```bash
sed -i 's/^VideoUrls=.*$/VideoUrls=/' ~/.config/plasma-org.kde.plasma.desktop-appletsrc ~/.config/kscreenlockerrc
```

## Lisans

Bu proje **CC BY-NC-SA 4.0** (Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International) lisansı altındadır.

- **Atıf (BY):** Projeyi kullananlar "M-ARTS" adını belirtmek zorundadır.
- **Ticari Olmayan (NC):** Proje ticari amaçla kullanılamaz ve satılamaz.
- **Aynı Lisansla Paylaş (SA):** Değiştirilip paylaşılırsa aynı lisansla paylaşılmalıdır.

Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.

Telif hakkı © 2026 M-ARTS - <https://github.com/mx-merts>
