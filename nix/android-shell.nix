# Development shell for the Flutter app: Flutter, the Android SDK/NDK, a JDK, a Rust
# toolchain with the Android targets, and the libraries for the Linux desktop build.
{
  nixpkgs,
  system,
  fenix,
}:

let
  pkgs = import nixpkgs {
    inherit system;
    config = {
      # The Android SDK is unfree and needs its license accepted.
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };

  # Keep in line with Flutter's defaults (FlutterExtension.kt).
  ndkVersion = "28.2.13676358";
  buildToolsVersion = "36.1.0";

  android = pkgs.androidenv.composeAndroidPackages {
    platformVersions = [
      "35"
      "36"
    ];
    buildToolsVersions = [
      "35.0.0"
      # The Android Gradle Plugin's default; the SDK is read-only, so it must be here.
      "36.0.0"
      buildToolsVersion
    ];
    includeNDK = true;
    ndkVersions = [ ndkVersion ];
    cmakeVersions = [ "3.22.1" ];
    includeEmulator = false;
    includeSystemImages = false;
  };
  sdk = "${android.androidsdk}/libexec/android-sdk";

  rust = fenix.combine [
    fenix.stable.cargo
    fenix.stable.rustc
    fenix.stable.clippy
    fenix.stable.rustfmt
    fenix.stable.rust-src
    fenix.targets.aarch64-linux-android.stable.rust-std
    fenix.targets.armv7-linux-androideabi.stable.rust-std
    fenix.targets.x86_64-linux-android.stable.rust-std
  ];
in
pkgs.mkShell {
  packages = [
    rust
    pkgs.flutter
    pkgs.jdk17
    pkgs.cargo-ndk
    pkgs.flutter_rust_bridge_codegen
    pkgs.cargo-expand # used by flutter_rust_bridge_codegen
    android.androidsdk
    pkgs.pkg-config
    # Linux desktop build (`flutter build linux`): plugin dependencies.
    pkgs.libsecret
  ];

  ANDROID_HOME = sdk;
  ANDROID_SDK_ROOT = sdk;
  ANDROID_NDK_HOME = "${sdk}/ndk/${ndkVersion}";
  JAVA_HOME = pkgs.jdk17.home;
  # Gradle downloads a dynamically linked aapt2 that can't run on NixOS; use the SDK's.
  GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/${buildToolsVersion}/aapt2";

  shellHook = ''
    export PUB_CACHE="$PWD/.pub-cache"
  '';
}
