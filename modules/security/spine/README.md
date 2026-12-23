# SPINE-0.3.0 — Security Spine

> THORNS'un omurgası: güvenlikle ilgili her şeyi görür, derecelendirir, yazar ve haber verir. `HOLD` modunda virüslü dosyanın açılmasını da engeller. SKIN ağı, NERV donanımı izler.

## Kullanım

```bash
SPINE                  # rapor
SPINE THREATS          # tehditler        (hepsinde: -n 50)
SPINE ACTIONS          # yapılan müdahaleler
SPINE FLAWS            # sistemin sorunları
SPINE LOG              # hepsi, süzülmemiş
SPINE SHOW 12          # tek kayıt
SPINE STATUS           # parçalar çalışıyor mu?
sudo SPINE WATCH       # her şeyi haber ver, hiçbir şeyi durdurma
sudo SPINE HOLD        # virüslü dosya açılmasın (her açılışta bu)
sudo SPINE ALLOW 12    # yanlış alarm; geri: DENY 12
sudo SPINE CLEAR 12    # ilgilendim; hepsi: CLEAR ALL
```

Büyük/küçük harf fark etmez. Okumak `sudo` istemez, değiştirmek ister.

## Dereceler

| Derece | Örnek | Bildirim |
| --- | --- | --- |
| INFO | Mod değişti, uykudaki bilinen LKRG yanlış alarmı | Yok |
| LOW | İstenmeyen program, test dosyası | Kendiliğinden kaybolur |
| MEDIUM | Başlangıç kaydı değişti, oltalama, kripto madencisi, düzgün olmayan kapanma | Sen kapatana kadar kalır |
| HIGH | Truva atı, şifre çalan, fidye yazılımı, **türü anlaşılamayan her virüs** | Kalır, belirgin |
| CRITICAL | Çekirdeğe saldırı, Nix deposu dışından sürücü | Kalır, en üstte |

Virüsün türü imzanın adından okunur (`grade.rs`); ad bir ipucudur, yanılabilir. Diğer araçların eski adları (`notice`, `warn`, `crit`) kabul edilir.

Raporda durum: `HELD` şu an açılamaz · `OPEN` engele güvenme · `SEEN` dosya değil, bir olay · `GONE` dosya yerinde yok · `ALLOWED` / `CLEARED` senin kararın. `HELD` yalnızca engel **şu an gerçekten çalışıyorsa** yazar.

## Kapı (`spine-gate`)

Bir program korunan yerde dosya açınca çekirdek SPINE'a sorar (fanotify). SPINE dosyayı tanıklara gösterir, virüs diyen varsa açtırmaz. Cevap dosya değişene kadar hatırlanır, yani her dosya **bir kez** taranır. Yeni gelen dosyalar kimse açmadan arkada taranır.

- **Korunan yerler:** ClamAV'ın `OnAccessIncludePath` listesi (İndirilenler, Masaüstü; alt klasörlerle) ve `/run/media` altına bağlanan her sürücü. Virüslü bulunan dosya korunan yerin dışına taşınsa da kapı yeniden başlayana kadar açılamaz.
- **Neden ClamAV'ın kendi engellemesi değil?** Her okuma adımında dosyayı baştan tarıyor: 20 MB temiz dosya 0.005 sn'den 4 sn'ye çıktı. Aynı deneyde SPINE: ilk açılış 0.4 sn, sonrakiler 0.004 sn (23 Aralık 2026, küçük imza listesiyle).
- **Bilgisayarı kilitlemez.** Tarayıcı kapalıysa dosya hemen açılır. Tarama 8 sn'yi aşarsa açılır; üç kez üst üste olursa bir dakika kimse beklemez. Kapı donarsa systemd 20 sn'de öldürür, çekirdek bekleyenleri bırakır.

**Durduramadıkları:** 25 MB üstü dosyalar (`programs.spine.maxFileSizeMB`), başka klasörler, tarayıcının tanımadığı virüs. Root dosyayı okuyabilir (tarayıcılar root), çalıştıramaz.

**Tanıklar** (`witness.rs`): karar SPINE'ındır, tarayıcı yalnızca tanıktır. Şimdilik bir tane var (ClamAV). İki tanık aynı dosyaya virüs derse derece bir basamak yükselir.

## Kayıt

Tek dosya: `/var/lib/spine/events.jsonl`; defterler onun görünümleridir. Her satır yazıldığı anda diske indirilir. Güç kesilince başına sıfır baytlar yapışan satırlar da okunur (0.2 bunları sessizce atlıyordu). 10000 satırı aşınca eskiler silinir, defterlere ait olanlar kalır. İzin verilen dosyalar içeriğiyle (SHA-256) `/var/lib/spine/allowed`'da tutulur: bir baytı değişse izin düşer.

## Dosyalar

| Dosya | Ne |
| --- | --- |
| `default.nix` | Servisler (`spined`, `spine-gate`, `spine-notify`) ve seçenekler |
| `source/src/gate.rs` | Kapı |
| `source/src/witness.rs`, `grade.rs` | Tanıklar ve hüküm, dereceler |
| `source/src/event.rs` | Kayıt ve defterler |
| `source/src/audit.rs`, `clam.rs`, `lkrg.rs`, `kernel.rs`, `flaws.rs` | Olay kaynakları |
| `source/src/cli.rs`, `notify.rs` | Rapor ve komutlar, bildirimler |

Testler: `cd source && cargo test` (50 test).
