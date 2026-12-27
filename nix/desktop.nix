# The desktop app for Linux: a front end for the irohmerged daemon (from the irohmerge
# package or the NixOS module).
{
  lib,
  flutter,
  rustPlatform,
  libsecret,
  makeDesktopItem,
  copyDesktopItems,
}:

let
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  # The Rust library the app loads (crates/ffi).
  ffi = rustPlatform.buildRustPackage {
    pname = "irohmerge-ffi";
    inherit version;
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../crates
      ];
    };
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "-p"
      "irohmerge-ffi"
    ];
    # Tested with the main package.
    doCheck = false;
    installPhase = ''
      runHook preInstall
      install -Dm644 -t $out/lib "$(find target -path '*/release/libirohmerge_ffi.so' | head -n1)"
      runHook postInstall
    '';
  };
in
flutter.buildFlutterApplication {
  pname = "irohmerge-desktop";
  inherit version;
  src = lib.fileset.toSource {
    root = ../app;
    fileset = lib.fileset.difference ../app (
      lib.fileset.unions [
        (lib.fileset.maybeMissing ../app/build)
        (lib.fileset.maybeMissing ../app/.dart_tool)
        (lib.fileset.maybeMissing ../app/.pub-cache)
        ../app/android
      ]
    );
  };
  autoPubspecLock = ../app/pubspec.lock;

  env.IROHMERGE_FFI_LIB = "${ffi}/lib/libirohmerge_ffi.so";
  buildInputs = [ libsecret ];
  nativeBuildInputs = [ copyDesktopItems ];

  desktopItems = [
    (makeDesktopItem {
      name = "irohmerge";
      desktopName = "irohmerge";
      comment = "Peer-to-peer sync of passwords, notes, contacts and calendars";
      exec = "irohmerge-desktop";
      icon = "folder-sync";
      categories = [
        "Network"
        "Utility"
      ];
    })
  ];

  # The bundle's executable is called irohmerge, like the CLI; rename it.
  postInstall = ''
    mv $out/bin/irohmerge $out/bin/irohmerge-desktop
  '';

  passthru = { inherit ffi; };

  meta = {
    description = "Desktop app for the irohmerge sync daemon";
    license = lib.licenses.gpl3Plus;
    mainProgram = "irohmerge-desktop";
    platforms = lib.platforms.linux;
  };
}
