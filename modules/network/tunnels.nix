# Tools for tunnels of one's own: only the packages, nothing here starts by itself or
# changes the network. Servers and keys are typed into the programs, never into this
# (public) repository.
#
#   Throne    window for Xray (VLESS REALITY) and AmneziaWG. It offers a proxy on this
#             computer (127.0.0.1); a program uses it when it is told to. Its TUN mode
#             stays off: ThroneCore would get cap_net_admin, cap_sys_ptrace and
#             cap_dac_read_search with it.
#   zapret2   the package from nixpkgs, without a service or settings.
{ pkgs, ... }:

{
  programs.throne.enable = true;

  environment.systemPackages = [ pkgs.zapret2 ];
}
