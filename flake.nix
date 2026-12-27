{
  description = "irohmerge: peer-to-peer CRDT sync for passwords, notes, contacts and calendars";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";
    # Rust toolchains with Android targets, for the app. Fetched as a tarball rather than
    # with github: so it doesn't count against the GitHub API rate limit.
    fenix = {
      # A fixed commit: the tarball of a branch changes and breaks the lock.
      url = "https://github.com/nix-community/fenix/archive/b04a181d94ed7167ae57a4b2eca5b6b0ca6aa091.tar.gz";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      fenix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        irohmerge = pkgs.callPackage ./nix/package.nix { };
        default = irohmerge;
        # The desktop app (a front end for the daemon).
        irohmerge-desktop = pkgs.callPackage ./nix/desktop.nix { };
        # Unfree (Android SDK); only for testing the app.
        android-emulator = import ./nix/android-emulator.nix {
          inherit nixpkgs;
          inherit (pkgs.stdenv.hostPlatform) system;
        };
      });

      nixosModules = rec {
        irohmerge = import ./nix/module.nix self;
        default = irohmerge;
      };

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.irohmerge;
        nixos = import ./nix/test.nix { inherit self pkgs; };
      });

      devShells = forAllSystems (pkgs: {
        # Everything needed to build the Android app: `nix develop .#android`.
        android = import ./nix/android-shell.nix {
          inherit nixpkgs;
          inherit (pkgs.stdenv.hostPlatform) system;
          fenix = fenix.packages.${pkgs.stdenv.hostPlatform.system};
        };

        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.irohmerge ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
          ];
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
