{
  lib,
  rustPlatform,
  cacert,
}:

let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };
in
rustPlatform.buildRustPackage {
  pname = "irohmerge";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;
  inherit src;

  cargoLock.lockFile = ../Cargo.lock;

  cargoBuildFlags = [
    "-p"
    "irohmerged"
    "-p"
    "irohmerge-cli"
  ];

  # Run the whole workspace's tests, including the end-to-end sync test, which only uses
  # loopback networking.
  cargoTestFlags = [ "--workspace" ];
  # The HTTP client used by the CalDAV tests refuses to start without CA certificates,
  # even for plain-HTTP requests to localhost.
  nativeCheckInputs = [ cacert ];

  meta = {
    description = "Peer-to-peer CRDT sync for passwords, notes, contacts and calendars over iroh";
    license = lib.licenses.gpl3Plus;
    mainProgram = "irohmerge";
    platforms = lib.platforms.linux;
  };
}
