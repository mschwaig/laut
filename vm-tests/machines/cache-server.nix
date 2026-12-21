# The HTTP trace cache. It serves /var/lib/cache and accepts uploads into it.
{ pkgs, cachePort }:

let
  # The server doesn't depend on the package under test, so it uses the
  # rolling infra pkgs.
  httpCacheServer = pkgs.writeShellScriptBin "http-cache-server" ''
    exec ${pkgs.python3}/bin/python3 ${../http-cache-server.py}
  '';
in

{
  systemd.services.http-cache-server = {
    description = "HTTP binary cache server with PUT support";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      ExecStart = "${httpCacheServer}/bin/http-cache-server";
      User = "root";
      Group = "root";
    };
  };

  networking.firewall.allowedTCPPorts = [
    cachePort
  ];
}
