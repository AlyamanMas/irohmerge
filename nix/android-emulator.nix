# A script that starts an Android emulator (x86_64, Android 15) for testing the app:
#   nix run .#android-emulator
# Install the app with `adb install app/build/app/outputs/flutter-apk/app-debug.apk`.
{ nixpkgs, system }:

let
  pkgs = import nixpkgs {
    inherit system;
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };
in
pkgs.androidenv.emulateApp {
  name = "irohmerge-emulator";
  platformVersion = "35";
  abiVersion = "x86_64";
  systemImageType = "google_apis";
}
