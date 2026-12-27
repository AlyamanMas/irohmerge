# NixOS module for the irohmerge sync daemon.
#
# The daemon runs as a system service under a chosen user account (so the notes folder and
# kdbx file it bridges belong to that user). Example:
#
#   services.irohmerge = {
#     enable = true;
#     user = "alice";
#     settings = {
#       device_name = "laptop";
#       notes.folder = "/home/alice/Notes";
#       passwords.kdbx = "/home/alice/Passwords.kdbx";
#       network.relay = [ "https://relay.example.org" ];   # optional self-hosted relay
#       expose.ssh = "127.0.0.1:22";                         # reachable by paired devices
#     };
#     desktop = true;                                        # the desktop app
#   };
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.irohmerge;
  uid = config.users.users.${cfg.user}.uid or null;
  toml = pkgs.formats.toml { };
  socket = "/run/irohmerge/irohmerged.sock";
  configFile = toml.generate "irohmerge.toml" (
    lib.recursiveUpdate {
      data_dir = cfg.dataDir;
      inherit socket;
    } cfg.settings
  );
in
{
  options.services.irohmerge = {
    enable = lib.mkEnableOption "the irohmerge peer-to-peer sync daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "irohmerge.packages.\${system}.default";
      description = "The irohmerge package to use.";
    };

    desktop = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Install the desktop app (`irohmerge-desktop`), a front end for the daemon. Its
        settings page is read-only, since the module generates the configuration.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      description = ''
        User account the daemon runs as. Bridged files (notes folder, kdbx file) are
        read and written as this user, and only this user can use the `irohmerge` CLI.
      '';
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = config.users.users.${cfg.user}.group or "users";
      defaultText = lib.literalExpression "config.users.users.\${user}.group";
      description = "Group the daemon runs as.";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/irohmerge";
      description = "Where the device key and the database are stored.";
    };

    vaultKeyCredential = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = "/etc/credstore.encrypted/irohmerge-vault-key";
      description = ''
        A systemd credential (optionally encrypted with `systemd-creds encrypt`) holding
        the hex-encoded vault key, to unlock the password vault at boot, e.g. on an
        always-on peer. Without it, unlock with `irohmerge unlock`.
      '';
    };

    port = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = null;
      example = 4919;
      description = ''
        Fixed UDP port for sync. With relays, a random port works through firewalls. For
        direct connections without relays (e.g. a LAN without internet), set a port and
        `openFirewall`.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Allow incoming mDNS and, if set, the sync `port`, so devices on the local network
        can find and reach this one without the internet. With relays, connections need
        no open ports: iroh punches through NATs and stateful firewalls.
      '';
    };

    settings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example = lib.literalExpression ''
        {
          device_name = "server";
          collections.notes = false;
          dav.listen = "127.0.0.1:5232";
        }
      '';
      description = ''
        Daemon configuration, see the irohmerge README for all options. `data_dir` and
        `socket` are set by the module.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [
      cfg.package
    ]
    ++ lib.optional cfg.desktop self.packages.${pkgs.stdenv.hostPlatform.system}.irohmerge-desktop;
    environment.sessionVariables.IROHMERGE_SOCKET = socket;

    services.irohmerge.settings.passwords.unlock_key_file = lib.mkIf (cfg.vaultKeyCredential != null) (
      "/run/credentials/irohmerged.service/vault-key"
    );

    systemd.tmpfiles.settings.irohmerge.${cfg.dataDir}.d = {
      inherit (cfg) user group;
      mode = "0700";
    };

    systemd.services.irohmerged = {
      description = "irohmerge peer-to-peer sync daemon";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = {
        RUST_LOG = lib.mkDefault "info,iroh=warn,noq=warn";
      }
      # Desktop notifications for received files go to the user's session bus.
      // lib.optionalAttrs (uid != null) {
        DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/${toString uid}/bus";
      };
      path = [ pkgs.libnotify ];
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "irohmerged"} --config ${configFile}";
        User = cfg.user;
        Group = cfg.group;
        RuntimeDirectory = "irohmerge";
        RuntimeDirectoryMode = "0700";
        Restart = "on-failure";
        RestartSec = 5;
        LoadCredentialEncrypted = lib.mkIf (cfg.vaultKeyCredential != null) [
          "vault-key:${cfg.vaultKeyCredential}"
        ];

        # Hardening. The daemon needs the network and the user's bridged files.
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ cfg.dataDir ] ++ lib.optional (config.users.users ? ${cfg.user}) config.users.users.${cfg.user}.home;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ];
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
          "AF_NETLINK"
        ];
        CapabilityBoundingSet = "";
        UMask = "0077";
      };
    };

    services.irohmerge.settings.network.port = lib.mkIf (cfg.port != null) cfg.port;
    networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall ([ 5353 ] ++ lib.optional (cfg.port != null) cfg.port);
  };
}
