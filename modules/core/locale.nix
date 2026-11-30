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
