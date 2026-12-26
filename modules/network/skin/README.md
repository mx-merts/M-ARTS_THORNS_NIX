# SKIN-0.2.5 — Network Membrane

> THORNS'un derisi: dış dünyayla aradaki zar. Ağ güvenliğinin bütün katmanlarını tek komutla sıkar ya da gevşetir. SPINE güvenliği izler, NERV donanımı; SKIN ağı.

## Ne yapar?

| Parça | Ne zaman | Ne yapar |
| --- | --- | --- |
| `skin-watch` servisi | Her açılışta, ağdan önce (root) | KILLSWITCH ve LAN kurallarını durumla eşit tutar, SEVER/ROT zamanlayıcısını işletir, tüneli ve DNS'i izler, elle kapatılan kill switch'i hatırlatır |
| `skin-notify` servisi | Giriş boyunca (kullanıcı) | Bekçinin olaylarını bildirime çevirir |
| `SKIN` komutu | Sen çalıştırınca | Durumu gösterir, katmanları değiştirir |

**Her açılış SEAL başlar.** Durum `/run/skin`'de (tmpfs); yeniden başlatınca bütün değişiklikler silinir. Kalıcı olan tek şey `SKIN TRUST` listesi.

## Üç durum

| Durum | İşaret | Ne zaman | Süre |
| --- | --- | --- | --- |
| **SEAL** | ● | Her zaman. En güçlü hâli | Kalıcı |
| **SEVER** | ✂ | Kafe, otel, okul: giriş sayfası (captive portal) olan ağ | 10 dk sonra kendiliğinden SEAL |
| **ROT** | ☠ | Son çare: hiçbir şey çalışmıyorsa | 30 dk sonra kendiliğinden SEAL, önce `ROT` yazdırarak onay ister |

Bütün katmanlar aynı durumdaysa adı **SEALED / SEVERED / ROTTEN**, karışıksa **◆ CUSTOM**. Bir katman istendiği gibi çalışmıyorsa **✖**.

## Kullanım

```bash
SKIN                       # bütün katmanların durumu
SKIN TUN                   # tek katmanın ayrıntısı
sudo SKIN SEVER            # giriş sayfası için aç
sudo SKIN SEAL             # geri kapat
sudo SKIN ROT              # her korumayı bırak (onay ister)
sudo SKIN ROT KS           # sadece kill switch'i kapat
sudo SKIN SEAL KS          # sadece kill switch'i aç
sudo SKIN SEVER TUN DNS    # birden çok katman
sudo SKIN TRUST            # bu Wi-Fi ev: LAN açık kalsın
sudo SKIN DISTRUST         # artık değil
SKIN HELP
```

Komut yapısı: **`SKIN <DURUM> [KATMAN..]`**. Katman verilmezse bütün deri değişir (zamanlayıcılı); verilirse sadece o katmanlar (zamanlayıcısız, sen geri alana kadar kalır; kill switch böyle kapalı kalırsa bekçi hatırlatır, aşağıda Bildirimler). Uzun/kısa ad, büyük/küçük harf fark etmez; kısa adlar (`TUN`, `KS`, `ID`) sadece komut yazarken kullanılır, ekranda ve bildirimlerde hep tam ad görünür. Okumak herkese açık; değiştirmek `sudo` ister.

## Katmanlar

| Katman | Kısa | SEAL | SEVER | ROT |
| --- | --- | --- | --- | --- |
| `DNS` | `DNS` | Şifreli + zararlı alan adı filtreli (dnscrypt-proxy) | Ağın kendi DNS'i | Ağın kendi DNS'i |
| `TUNNEL` | `TUN` | WARP bağlı, bütün trafik içinden | WARP kapalı | WARP kapalı |
| `KILLSWITCH` | `KS` | Tünelin dışına hiçbir şey çıkmaz | Kapalı | Kapalı |
| `LAN` | `LAN` | Bilinmeyen ağda sadece modem; bilinen ağda açık | Sadece modem | Açık |
| `IDENTITY` | `ID` | MAC her ağda farklı (Wi-Fi'da her açılışta da yeni), bilgisayar adı gönderilmez | Değişmez | Gerçek MAC + bilgisayar adı |

### Nasıl yapıldıkları

- **DNS:** SEAL `dnscrypt-proxy`'yi başlatır, bağlantının DNS ayarını geri yükler (`nmcli device reapply`) ve kartların DNS "varsayılan yol"unu kapatır (`resolvectl default-route <arayüz> false`): NetworkManager her kartı varsayılan yol yapıyor, resolved da sorguları dnscrypt'in yanında modemin (ISP'nin) şifresiz DNS'ine gönderiyordu. Kill switch açıkken bunlar tutuluyordu, kapalıyken sızıyordu. NetworkManager her yeniden bağlanmada ayarı geri açtığı için bekçi 3 sn'de bir kapatır. SEVER/ROT onu durdurur ve sorguları ağın DNS'ine verir (`resolvectl domain <arayüz> ~.`, `default-route true`). Giriş sayfaları ancak böyle açılır: sayfanın adresini sadece ağın DNS'i bilir.
- **TUNNEL:** `warp-cli connect / disconnect`. Bağlanması en fazla 15 sn beklenir.
- **KILLSWITCH ve LAN:** tek bir nftables tablosu, `inet skin`. Her değişiklikte bütünüyle, tek işlemde yeniden kurulur. **Çıkan** trafiğe bakar; gelen bağlantıları NixOS güvenlik duvarı her durumda kapalı tutar. **Fail-closed (0.2.0):** sadece loopback, tüneller (çekirdekteki türü `tun` ya da `wireguard` olan arayüzler: WARP, Proton) ve libvirt köprüleri (`virbr*`) serbest; **geri kalan her arayüz kart sayılır** ve süzülür. 0.1.0'a kadar tersiydi: sadece SKIN'in tanıdığı kartlar süzülüyordu; USB modem (wwan), PPP, macvlan gibi tanımadığı arayüzler ve yeni takılan USB Ethernet / telefon paylaşımı bir sonraki tura (3 sn) kadar korumasızdı. Artık yeni bir arayüz ilk paketinden itibaren tutulur. Kill switch açıkken kartlardan sadece şunlar çıkabilir: adres alma (DHCP, IPv6 komşu keşfi; DHCPv6 sadece istemci portundan, 546 → 547, yerel ağdaki sunuculara: `ff02::1:2` grubu ya da `fe80::` adresleri. 0.2.0'a kadar 547. porta giden her UDP paketi her yere geçiyordu), WARP'ın kendi uç noktaları ve bağlantı kontrolleri (üç Cloudflare adresine yalnızca 80. port), şifreli DNS sunucuları (yalnızca 53, 443 ve 8443 portları, 0.2.2) ve Proton'un uç noktası (kernel WireGuard: `wg show`; Proton protocols / Stealth: etkin VPN bağlantısının ayarlarındaki `"endpoint"`). Gerisi reddedilir ve sayılır (`SKIN KS` → HELD); neyin tutulduğu çekirdek günlüğüne de yazılır, dakikada en fazla 10 satır: `sudo journalctl -k -g skin-ks` (`DST=` hedef, `DPT=` port, `UID=` hangi kullanıcı).
- **Sanal makineler (0.1.0):** tablonun ikinci zinciri `routed`, bilgisayarın başkası için **yönlendirdiği** trafiğe bakar: virt-manager / libvirt sanal makineleri (NAT, `virbr0`). Aynı iki katman orada da işler: LAN kapalıysa VM yerel ağa ulaşamaz, kill switch açıkken VM'in trafiği karttan doğrudan çıkamaz (WARP bağlıyken tünelden çıkar). VM'ler için ayrıcalık yok: DHCP, WARP ve DNS istisnaları sadece bilgisayarın kendisi için. Tutulan VM trafiği: `sudo journalctl -k -g skin-ks-fwd`. Ayrıca kartlardan **gelen** yeni bağlantılar hiçbir zaman yönlendirilmez (`skin: not a router`): libvirt yönlendirmeyi açınca okul ağındaki biri THORNS'u yönlendirici olarak kullanamasın. Tam ROT'ta bu zincir de yoktur (bilinen ağda sadece kill switch kapatıldığında korunur, 0.2.2).
- **IDENTITY:** MAC, NetworkManager'da **bellekte ve geçici olarak** değişir (`nmcli connection modify --temporary`), diske hiçbir şey yazılmaz. Değişiklik Wi-Fi'ı yeniden bağlar. Normal hâli `privacy.nix`'te: MAC her ağda farklı. Wi-Fi'da her açılışta da yeni; aynı açılış içinde kopup bağlanınca aynı kalır (kafe girişi kaybolmasın diye). Ethernet'te açılıştan açılışa sabit: her açılışta değişen MAC'e bazı modemlerin DHCP'si cevap vermiyordu (ana README, "Ethernet bazı açılışlarda IP alamıyor").

## Kafede: giriş sayfası

```bash
sudo SKIN SEVER     # ✂ SEVERED ── neverssl.com'u aç, giriş yap
sudo SKIN SEAL      # ● SEALED ── was open for 2:13
```

Sayfa kendiliğinden açılmazsa tarayıcıda `http://neverssl.com`. SEAL'ı unutursan 10 dk sonra kendisi kapanır. SEVER sırasında kill switch kapalıdır: giriş yapana kadar başka uygulamalar da tünelsiz çıkabilir; kısa tut.

**WARP bu ağda çalışmıyorsa** (bazı okul ve kurum ağları engeller) SEAL `✖ TUNNEL SEVERED` der ve kill switch her şeyi tutar. Tünelsiz devam etmek için tünel ve kill switch birlikte bırakılır; DNS şifreli, LAN izole, MAC gizli kalır:

```bash
sudo SKIN SEVER TUN KS
```

## Bilinen ağlar (ev)

Bilinen ağda SEAL iken LAN açık kalır (yazıcı, telefon). Evde bir kez:

```bash
sudo SKIN TRUST
```

Liste `/var/lib/skin/known`'da, **sadece bu makinede** tutulur. Bilinçli olarak git'e yazılmaz: bir ev SSID'i, Wi-Fi haritalarında (WiGLE gibi) evin yerini bulmaya yeter. Herkese açık olmayan bir depo için Nix seçeneği de var: `programs.skin.knownNetworks = [ "..." ];`.

## Bildirimler

Kendi kanalı var (SPINE ve NERV'den bağımsız). Gönderdikleri:

- `SEALED ── 5 of 5 layers` · `SEVERED ── <ağ>` · `ROTTEN ── <ağ>` — bütün deri değişince
- `KILLSWITCH ROTTED`, `DNS TUNNEL SEVERED` — tek katman değişince
- `TUNNEL KICKED` — WARP 30 sn'dir yok, bekçi onu kesip yeniden bağladı (açılışta takılan WARP'ı böyle kurtarır). Yetmezse 90. ve 210. saniyede, sonra 5 dakikada bir sessizce yeniden dener (0.2.5)
- `TUNNEL SEVERED` — WARP 15 sn'dir yok (ekranda kalır); `TUNNEL ROTTING` — 5 dk'dır yok; `TUNNEL SEALED` — geri geldi. Bildirimde warp-cli'nin ne dediği de yazar; bekçinin WARP hakkında son gördüğü: `SKIN TUN` → WATCHER
- `HELD BY SPINE PANIC` / `SPINE LETS THE INTERNET BACK` — SPINE programların internetini bilerek kesti. Bu sürede WARP ve DNS alarmı yok; kill switch kapalı tutmaya devam eder. WARP'ın kendi hattı PANIC'te kesilmez (SPINE 0.6.9), bu yüzden tünel ayakta kalır; yine de kopmuşsa internet geri gelince hemen yeniden bağlanır, 30 saniye beklenmez. SKIN, tünelin durumunu 3 saniyede bir `/run/skin/tunnel` dosyasına yazar: SPINE PANIC'te okunan programlara internet, ancak burada `ready` yazınca verilir (tüneli `SEVER TUN` ile kendin kapattıysan da `ready` yazar)
- `sudo SKIN` ekranında `NOT SEALED   4 of 5 layers work` — SEAL istendi ama bir katman çalışmıyor. 0.2.4'e kadar tünel kopukken de `SEALED` yazıyordu
- `DNS SEVERED` / `DNS SEALED` — şifreli DNS cevap vermiyor / yine veriyor
- `KILLSWITCH SEVERED` / `KILLSWITCH SEALED` — kurallar yüklenemedi / yine yüklendi
- `SEVER EXPIRED ── SEALED` — zamanlayıcı doldu, deri kendiliğinden kapandı
- `UNKNOWN NETWORK ── <ağ>` — bilinmeyen bir Wi-Fi'a bağlandın
- `KILLSWITCH STILL OFF ── 30:00` — kill switch tek başına kapatıldı (`SKIN SEVER KS`, `SKIN ROT KS`, `SKIN SEVER TUN KS`) ve hâlâ kapalı: zamanlayıcısı yok, kendisi kapanmaz. İlki 30 dk sonra, sonra saatte bir (`1h 30m`, `2h 30m` ...). Bekçi hiçbir şeyi değiştirmez, sadece hatırlatır; geri açmak: `sudo SKIN SEAL KS`. Bütün deri SEVER / ROT iken gelmez (onun zamanlayıcısı var). rebuild.sh güncelleme boyunca WARP'ı kapattıysa ve derleme 30 dk'yı geçerse bu da gelir; betik bitince kill switch kendisi geri açılır

Ne göndereceğini görmek için: `SKIN NOTIFY --DRY` (açık kalır, Ctrl+C ile çık).

## Acil çıkış

Kill switch yüzünden internet yoksa ve SKIN de yardım etmiyorsa:

```bash
sudo SKIN ROT KS                     # önce bu
sudo nft delete table inet skin      # o da olmazsa: kuralları tamamen sil
```

İkincisinden sonra bekçi kuralları 3 sn içinde geri koyar; kalıcı çözüm için `SKIN ROT KS`. Yeniden başlatmak her şeyi SEAL'a döndürür.

## Proton VPN ile

TUNNEL katmanı WARP'tır. Proton kullanmak için:

```bash
sudo SKIN SEVER TUN KS    # WARP kapanır, kill switch Proton'un girişine izin versin
# Proton'u bağla
sudo SKIN SEAL KS         # kill switch Proton'un uç noktasını tanır ve kapanır
```

Proton bağlıyken bekçi WARP yok diye uyarmaz (TUN zaten SEVER). Bitince `sudo SKIN SEAL`: WARP geri gelir.

Uç nokta iki yerden okunur, 3 sn'de bir:

- **Proton protocols** (Smart, Wireguard UDP/TCP, Stealth; `proton0` tun aygıtı): etkin VPN bağlantısının ayarlarındaki `"endpoint"` (`nmcli -g vpn.data`). NetworkManager bunu bağlantı daha kurulurken yayımlar, yani Smart'ın Stealth'e geçmesi de kill switch'e takılmaz. Görülen uç nokta 2 dk daha açık kalır (`/run/skin/vpn-endpoints`): Proton yeniden bağlanırken bağlantıyı kapatıp yenisini açıyor; arada etkin bağlantı olmadığı anda kural düşerse yeni bağlantının el sıkışması engellenirdi.
- **Klasik WireGuard:** `wg show all endpoints`.

Sunucu değiştirirken uygulama yeni sunucuya bağlanmadan önce Proton'un API'sine de gidebilir; takılırsa `sudo SKIN SEVER KS` → bağlan → `sudo SKIN SEAL KS`.

## Başlık

Kitty'de başlık **ᛊᛕᛁȠ** olarak çizilir: ᛊ (rün sowilo), ᛕ (rün, K yerine), ᛁ (rün isaz), Ƞ (uzun bacaklı N, italik). NERV'deki ƝΞᚱꝞ gibi dördü de **Junicode**'dan gelir (`terminal.nix`). TTY'de ve boru (`|`) çıktısında düz `SKIN` yazılır.

## Dosyalar

| Dosya | Ne |
| --- | --- |
| `default.nix` | NixOS modülü: servisler, `/etc/skin/skin.conf`, `programs.skin.knownNetworks` |
| `package.nix` | Rust paketi; çalışma anı araçları (nft, nmcli, ip, warp-cli, wg, resolvectl, notify-send) |
| `source/src/main.rs` | Komut satırı ve durum değişikliği |
| `source/src/layers.rs` | Her katmanın SEAL / SEVER / ROT adımları ve sırası |
| `source/src/firewall.rs` | `inet skin` tablosu: KILLSWITCH ve LAN kuralları (`out`: bilgisayarın kendisi, `routed`: sanal makineler) |
| `source/src/net.rs` | Ağın şu anki hâli: kart, SSID, modem, WARP, MAC |
| `source/src/watch.rs` | Bekçi (`skin-watch`) |
| `source/src/notify.rs` | Bildirimler (`skin-notify`) |
| `source/src/report.rs` | Durum ekranı, katman ayrıntısı, yardım |
| `source/src/paint.rs` | Renkler, başlık, adım satırları |
| `source/src/state.rs` | `/run/skin` ve `/var/lib/skin` dosyaları |
| `source/src/model.rs` | Katman ve durum tanımları |
| `source/src/sys.rs` | Dosya okuma, süre sınırlı komut çalıştırma |

## Sınırlar

- SEVER'de kill switch tamamen kapalı. "Sadece giriş penceresi çıksın, diğer uygulamalar beklesin" (ayrı Firefox profili + nftables cgroup kuralı) sonraki sürümde.
- TUNNEL katmanı sadece WARP'ı yönetir; Proton elle bağlanır (yukarıda).
- Bilinen ağ sadece Wi-Fi adıyla (SSID) tanınır; Ethernet her zaman "bilinmeyen".
- Bilinen Wi-Fi ağında da MAC her açılışta yenidir.
