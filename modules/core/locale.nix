{ config, lib, pkgs, ... }:
{
  time.timeZone = "Europe/Istanbul";
  # Donanim saati (RTC) YEREL saatte, Windows gibi. THORNS hep Windows'lu
  # makinelerde aciliyor (laptop + okul); Windows RTC'yi yerel saatle tutar,
  # Linux UTC sanip saati 3 saat ileri gosteriyordu (okul, 30 Kasim 2026).
  # NTP duzeltince de RTC'ye UTC yaziyor, bu sefer Windows 3 saat geri
  # kalir. Turkiye'de yaz saati yok (2016'dan beri sabit +03), yerel
  # RTC'nin bilinen tek dezavantaji (DST gecisinde cift duzeltme) burada yok.
  time.hardwareClockInLocalTime = true;

  # Yerel RTC'yi acilista GERCEKTEN uygula. systemd ~4.6. sn'de "RTC yerel
  # saatte, 180 dk duzeltiyorum" diyor, ama RTC surucusu (rtc_cmos) bu
  # cekirdekte modul: ~5.1. sn'de yuklenince cekirdek saati RTC'den bir daha,
  # bu sefer UTC sanarak kuruyor (hctosys) ve duzeltmeyi siliyor (okul,
  # 30 Kasim 2026). Windows RTC'ye yerel saat yazdiysa THORNS 3 saat ileri
  # basliyordu. Bu servis rtc0 gorunur gorunmez RTC'yi /etc/adjtime'a gore
  # (LOCAL) yeniden okur. Sadece okur, RTC'ye yazmaz.
  # RTC'ye systemd-timesyncd de YAZMAZ (yerel saat ayarinda bilerek): RTC'de
  # eski bir UTC degeri kaldiysa kendiliginden duzelmez, THORNS her acilista
  # 3 saat GERI baslar (laptop, 22 Aralik 2026). Bir kez: README, "Saat".
  services.udev.extraRules = ''
    ACTION=="add", SUBSYSTEM=="rtc", KERNEL=="rtc0", TAG+="systemd", ENV{SYSTEMD_WANTS}+="thorns-rtc-local.service"
  '';
  systemd.services.thorns-rtc-local = {
    description = "Read the RTC as local time (after the RTC driver)";
    # Sadece acilista: rebuild'de yeniden calisinca NTP'nin duzelttigi saati
    # RTC'deki degerle eziyordu (22 Aralik 2026: saat 3 saat geri gitti).
    restartIfChanged = false;
    after = [ "dev-rtc0.device" ];
    before = [ "time-set.target" "systemd-timesyncd.service" ];
    unitConfig = {
      DefaultDependencies = false;
      ConditionPathExists = "/etc/adjtime";
    };
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${pkgs.util-linux}/bin/hwclock --hctosys --rtc=/dev/rtc0";
    };
  };
  i18n.defaultLocale = "en_US.UTF-8";
  i18n.extraLocaleSettings = {
    LC_ADDRESS = "tr_TR.UTF-8";
    LC_IDENTIFICATION = "tr_TR.UTF-8";
    LC_MEASUREMENT = "tr_TR.UTF-8";
    LC_MONETARY = "tr_TR.UTF-8";
    LC_NAME = "tr_TR.UTF-8";
    LC_NUMERIC = "tr_TR.UTF-8";
    LC_PAPER = "tr_TR.UTF-8";
    LC_TELEPHONE = "tr_TR.UTF-8";
    LC_TIME = "tr_TR.UTF-8";
  };
  console.keyMap = "trq";
}
