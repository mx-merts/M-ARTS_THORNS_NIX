{ config, lib, pkgs, ... }:
{
  time.timeZone = "Europe/Istanbul";
  # The hardware clock (RTC) runs in LOCAL time, like Windows. THORNS always
  # boots on computers that also run Windows (laptop + school). Windows keeps
  # the RTC in local time; Linux took it for UTC and was 3 hours ahead (school,
  # 30 Nov 2026). After NTP corrected that, it wrote UTC into the RTC and then
  # Windows was 3 hours behind. Turkey has no daylight saving time (fixed +03
  # since 2016), so the one known drawback of a local RTC does not apply here.
  time.hardwareClockInLocalTime = true;

  # REALLY apply the local RTC at boot. At ~4.6 s systemd says "RTC configured
  # in localtime, applying delta of 180 minutes", but the RTC driver (rtc_cmos)
  # is a module in this kernel: when it loads at ~5.1 s, the kernel sets the
  # clock from the RTC once more, this time as UTC (hctosys), and undoes the
  # correction (school, 30 Nov 2026). If Windows had written local time, THORNS
  # started 3 hours ahead. This service reads the RTC again, according to
  # /etc/adjtime (LOCAL), as soon as rtc0 appears. It only reads the RTC.
  # systemd-timesyncd does NOT write to the RTC either (on purpose, with local
  # time): an old UTC value in there does not correct itself, and THORNS starts
  # 3 hours BEHIND at every boot (laptop, 22 Dec 2026). Fix it once: README,
  # "Saat".
  services.udev.extraRules = ''
    ACTION=="add", SUBSYSTEM=="rtc", KERNEL=="rtc0", TAG+="systemd", ENV{SYSTEMD_WANTS}+="thorns-rtc-local.service"
  '';
  systemd.services.thorns-rtc-local = {
    description = "Read the RTC as local time (after the RTC driver)";
    # At boot only: running again during a rebuild replaced the clock that NTP
    # had corrected with the value in the RTC (22 Dec 2026: 3 hours back).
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
  # Everything is in English. Dates and numbers are written in English as well,
  # but in the order used here: en_GB = day before month, 24-hour clock, week
  # starts on Monday, "8.05". Currency, paper size etc. stay Turkish.
  i18n.defaultLocale = "en_US.UTF-8";
  i18n.extraLocaleSettings = {
    LC_ADDRESS = "tr_TR.UTF-8";
    LC_IDENTIFICATION = "tr_TR.UTF-8";
    LC_MEASUREMENT = "tr_TR.UTF-8";
    LC_MONETARY = "tr_TR.UTF-8";
    LC_NAME = "tr_TR.UTF-8";
    LC_NUMERIC = "en_GB.UTF-8";
    LC_PAPER = "tr_TR.UTF-8";
    LC_TELEPHONE = "tr_TR.UTF-8";
    LC_TIME = "en_GB.UTF-8";
  };
  console.keyMap = "trq";
}
