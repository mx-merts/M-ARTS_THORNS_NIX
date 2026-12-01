# AMAC: Ag izini azaltma (SKIN'in IDENTITY katmaninin SEAL hali). MAC adresi
# AG BASINA ve ACILIS BASINA farkli: ayni agi yarin tekrar ziyaret eden
# "ayni cihaz" diye taninmaz, farkli aglar da birbirine baglanamaz. Ayni
# acilista kopup yeniden baglaninca MAC degismez: kafede giris sayfasi
# girisi Wi-Fi kopmalariyla kaybolmaz. Ayni mantik IPv6 kimliklerine de
# uygulanir (DHCPv6 DUID ve kalici IPv6 adresi stable-id'den turetilir);
# gecici IPv6 adresleri tercih edilir, kalici cihaz kimligi disariya sizmaz.
# Gercek MAC sadece SKIN ROT ID ile (bellekte, gecici) kullanilir.

{ config, lib, pkgs, ... }:

{
  # "stable" = connection.stable-id'den uretilir; stable-id asagida
  # baglanti + acilis kimligi: ag basina farkli, her acilista yeni.
  networking.networkmanager.wifi.macAddress = "stable";
  networking.networkmanager.ethernet.macAddress = "stable";

  # IPv6 privacy extensions -- gecici (rastgele) adresler tercih edilir,
  # kalici arayuz kimligine dayali adresler disari sizmaz
  networking.tempAddresses = "default";

  networking.networkmanager.connectionConfig = {
    # MAC, DHCPv6 DUID ve kalici IPv6 adresinin tohumu: ${CONNECTION} =
    # baglanti (ag) kimligi, ${BOOT} = bu acilisin kimligi.
    "connection.stable-id" = "\${CONNECTION}/\${BOOT}";
    # DHCP isteklerinde bilgisayar adini ("THORNS") gonderme: okul/kafe
    # modemi ve ag yoneticisi seni adinla goremesin. MAC rastgelelestirme
    # ile birlikte anlamli olur.
    "ipv4.dhcp-send-hostname" = false;
    "ipv6.dhcp-send-hostname" = false;
    # DHCPv6 kimligi: varsayilan ("lease") machine-id'den uretiliyor ve HER
    # agda ayni. stable-uuid: baglanti basina farkli, o ag icin sabit.
    "ipv6.dhcp-duid" = "stable-uuid";
    # Kalici IPv6 adresi: kayitli baglantilarin varsayilani MAC'ten (EUI-64)
    # turetiyordu. stable-privacy (RFC 7217): ag basina farkli, sabit.
    "ipv6.addr-gen-mode" = "stable-privacy";
    # LLMNR / mDNS her baglantida kapali (dns.nix'teki resolved ayariyla ayni)
    "connection.llmnr" = 0;
    "connection.mdns" = 0;
  };

  # ETHERNET: MAC ag basina farkli ama ACILISTAN ACILISA SABIT (${BOOT} yok).
  # Kablolu agda her acilista yeni MAC = modemin DHCP'si her acilista "yeni
  # cihaz" goruyordu; havuz dolunca ya da modem yavas kalinca IP alinamiyordu
  # (29 Kasim 2026, acilis -3: link 12. sn'de up, 45 sn DHCP cevapsiz, NM
  # "Activation failed"; 1-2 reboot = yeni MAC = bazen duzeliyordu). Okul ve
  # ev yine farkli MAC gorur (ag basina); sadece ayni ag seni gunler boyunca
  # ayni cihaz olarak taniyabilir. Wi-Fi'da her acilis yeni MAC kalir
  # (kafe/okul Wi-Fi'i: asil iz birakilan yer). [connection] bolumu her zaman
  # EN SON bakildigi icin bu bolum ethernet'te ondan once gelir.
  networking.networkmanager.settings."connection-ethernet" = {
    "match-device" = "type:ethernet";
    "connection.stable-id" = "\${CONNECTION}";
  };

  # Baglanti basarisiz olursa (DHCP cevapsiz vb.) NetworkManager 4 denemeden
  # sonra vazgeciyordu -> reboot gerekiyordu. 0 = vazgecme, denemeye devam et.
  networking.networkmanager.settings.main."autoconnect-retries-default" = 0;

  # DHCP adimlari da gunluge yazilsin (varsayilan WARN: acilis -3'te neden IP
  # alinamadigi gorulemedi). journald 500 MB ile sinirli (auditing.nix).
  networking.networkmanager.logLevel = "INFO";

  # Konum servisi (GeoClue) KAPALI. Plasma onu varsayilan olarak acar; konum
  # isteyen bir program olunca cevredeki Wi-Fi aglarinin MAC adreslerini
  # (BSSID) beacondb'ye gonderip konum sorar: yukarida gizlenen kimlik yerine
  # okulun / evin kendisi disariya soylenir. Saat dilimi elle (locale.nix),
  # Serpantinum ve Ski kullanmiyor. Bedeli: Plasma Gece Isigi'nin "konuma
  # gore gun batimi" modu calismaz -> "Ozel saatler" ya da elle konum gir.
  services.geoclue2.enable = lib.mkForce false;
}
