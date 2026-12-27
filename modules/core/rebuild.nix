# rebuild.sh has a question: the sound of it, in the session of the user
# (rebuild.sh, call_user). The window is brought to the front by the script itself.
{ pkgs, ... }:

{
  systemd.user.services.thorns-question = {
    description = "rebuild.sh has a question (sound)";
    serviceConfig = {
      Type = "oneshot";
      Slice = "session.slice";
      TimeoutStartSec = 10;
      ExecStart = "${pkgs.pipewire}/bin/pw-play ${pkgs.sound-theme-freedesktop}/share/sounds/freedesktop/stereo/dialog-warning.oga";
    };
  };
}
