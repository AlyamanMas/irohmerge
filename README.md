# irohmerge

Peer-to-peer sync for passwords, notes, contacts and calendars, without a cloud service.

Every device keeps a full copy of your data as [Automerge](https://automerge.org) CRDT
documents and syncs directly with your other devices over [iroh](https://iroh.computer).
Because CRDTs merge concurrent edits instead of producing conflict files, two devices can
be edited while offline and still converge. iroh connects devices through NATs (with
relays as a fallback), so no port forwarding or VPN is needed.

irohmerge has no UI for the data itself. It plugs into the apps you already use:

| Data      | Linux / Windows                                  | Android                                                   |
|-----------|--------------------------------------------------|-----------------------------------------------------------|
| Passwords | a KeePass `.kdbx` file (KeePassXC, ...)          | a `.kdbx` file (KeePassDX, ...)                           |
| Notes     | a folder of Markdown files (Obsidian, any editor)| a Markdown folder                                         |
| Calendars | local CalDAV server (Thunderbird, Evolution, ...)| the system calendar, plus the CalDAV server               |
| Contacts  | local CardDAV server                             | the system contacts, plus the CardDAV server              |

## Status

| Part | State |
|------|-------|
| Rust core: sync, pairing, vault, history | working; unit and end-to-end tests |
| Notes folder, kdbx bridge, CalDAV/CardDAV | working; kdbx also tested against `keepassxc-cli` |
| Linux daemon, CLI, Nix package, NixOS module | working; two-VM NixOS test |
| Android app | working; tested in an emulator against the Linux daemon: pairing, notes, contacts and calendars both ways (including concurrent edits), KeePass file and password history |
| Windows app | builds the same code; not built or tested yet (needs Windows) |

## Quick start (Linux)

With Nix: `nix run github:…/irohmerge#irohmerge` or add the NixOS module (below). Otherwise
`cargo build --release -p irohmerged -p irohmerge-cli`.

```sh
irohmerged &                      # or run it as a service
irohmerge status

# On the first device: show a pairing code (and QR code)
irohmerge pair --wait
# On the second device: enter it
irohmerge join AEJSJ-EIJWK-...

# Passwords: set up the vault on each device (each device has its own passphrase)
irohmerge passwords setup
irohmerge passwords kdbx-password  # master password of the bridged .kdbx file
irohmerge unlock                   # after restarts (or `--remember`, see below)

# Calendars and contacts: connect your apps to the local server
irohmerge dav
```

## Android and Windows app

The Flutter app in `app/` (Material 3, using your wallpaper colours on Android 12+) runs the
same Rust core in-process:

- **Overview** of this device, connected devices and what is synced.
- **Devices**: pair by showing a QR code + text code, by scanning a code (Android) or by
  typing one; see this device's id; remove devices.
- **Passwords**: set up / unlock / lock the vault ("stay unlocked" keeps the key in the
  Android Keystore or the Windows credential store), the KeePass file password, and every
  entry's history, where versions can be deleted.
- **Settings**: device name, which collections this device syncs, the notes folder and
  KeePass file, relays (public / your own / none), LAN discovery, the local CalDAV/CardDAV
  server, and on Android whether contacts and calendars appear in the phone's own apps.

On Android a foreground service keeps sync running in the background and starts at boot.
(It is declared as a "special use" service: Android limits ordinary data-sync services to six
hours a day, which doesn't work for a sync engine that has to stay reachable.)
Contacts and calendars are synced into the Android contacts/calendar providers by sync
adapters (using DAVx5's GPLv3 mapping libraries), so any contacts or calendar app shows them.
Edits made on the phone are merged with changes from other devices property by property.
The notes folder and KeePass file live in shared storage (`Documents/` by default) so apps
like Markor, Obsidian and KeePassDX can open them; this needs "all files access".

Building (needs the unfree Android SDK; the shell accepts its license):

```sh
nix develop .#android
cd app
flutter_rust_bridge_codegen generate   # after changing crates/ffi/src/api
flutter build apk                       # builds the Rust library via cargo-ndk
```

To try the app in an emulator: `nix run .#android-emulator`, then
`adb install app/build/app/outputs/flutter-apk/app-debug.apk`.

On Windows, install Rust and Flutter and run `flutter build windows` in `app/`; the build
compiles `crates/ffi` and bundles `irohmerge_ffi.dll`. On Windows sync runs while the app is
open.

QR codes are scanned and drawn with [zxing-cpp](https://github.com/zxing-cpp/zxing-cpp) (via
`flutter_zxing`), so the app contains no Google ML Kit or other closed-source components.

## Configuration

`~/.config/irohmerge/config.toml` (or `irohmerged --config <file>`). Everything is optional:

```toml
device_name = "laptop"                 # default: the host name
data_dir = "~/.local/share/irohmerge"  # device key and database

[network]
relay = "default"                      # "default": iroh's public relays (run by n0)
                                       # "disabled": direct connections only
                                       # ["https://relay.example.org"]: self-hosted relays
mdns = true                            # find devices on the LAN without internet
n0_discovery = true                    # publish/look up addresses via n0's DNS service
port = 4919                            # fixed UDP port (default random); open it in the
                                       # firewall for direct connections without relays

[collections]                          # opt this device out of a collection
passwords = true
notes = true
contacts = true
calendars = true

[notes]
folder = "~/Notes"

[passwords]
kdbx = "~/Passwords.kdbx"
keyfile = "~/Passwords.keyx"           # if the kdbx uses a key file
unlock_key_file = "/run/credentials/irohmerged.service/vault-key"

[dav]
enable = true
listen = "127.0.0.1:5232"
username = "irohmerge"
password_file = "..."                  # default: generated in data_dir
```

A self-hosted relay is the `iroh-relay` binary from the iroh project.

### NixOS

```nix
{
  inputs.irohmerge.url = "…";
  outputs = { nixpkgs, irohmerge, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      modules = [
        irohmerge.nixosModules.default
        {
          services.irohmerge = {
            enable = true;
            user = "alice";
            openFirewall = true;         # mDNS only; no ports are needed for sync
            settings = {
              notes.folder = "/home/alice/Notes";
              passwords.kdbx = "/home/alice/Passwords.kdbx";
            };
            # For an always-on peer that should unlock at boot:
            # vaultKeyCredential = "/etc/credstore.encrypted/irohmerge-vault-key";
          };
        }
      ];
    };
  };
}
```

`nix develop` gives a shell with the toolchain. `nix flake check` builds the package with
all tests and runs a NixOS VM test in which two machines without internet pair with the CLI
and sync notes and calendars.

## Pairing

`irohmerge pair` shows a one-time code (valid 10 minutes) as text and as a QR code. The
other device enters or scans it. The code contains the inviting device's id and a random
token. The QR code (and the full link `irohmerge pair` prints) also carries the device's
current addresses, so pairing works even where devices can't discover each other, e.g. on
a LAN without internet. Devices remember each other's addresses afterwards. Devices pair transitively: a device that joins learns about every other device in
the group.

`irohmerge status` shows this device's id, in groups like Syncthing's. `irohmerge remove
<id>` removes a device for good; no device in the group will sync with it again.

An always-on device (a Raspberry Pi, a small VPS) running the daemon is optional, but
it makes sync faster when your other devices are rarely online at the same time, and it
keeps an extra copy.

## Password history

Like KeePassXC, every entry keeps a history of previous versions. You can view and delete
history in KeePassXC's history tab, or with the CLI:

```sh
irohmerge history Mail                 # list (add --reveal to show values)
irohmerge history Mail --delete 6763…  # delete one entry, on all devices
irohmerge history Mail --delete-all
```

If two devices change the same field at the same time, one value wins and the other is
kept as a history entry, so a changed password is never silently lost.

## Security model

- **Transport.** iroh connections use QUIC with TLS 1.3. By default the key exchange is
  the post-quantum hybrid X25519MLKEM768. On top of that, every sync stream is encrypted
  again (ChaCha20-Poly1305) with keys derived from a 256-bit group secret shared only by
  paired devices and the TLS session's exported keying material. A recording of today's
  traffic stays confidential even if X25519 is broken later.
- **Pairing.** The group secret is handed to a new device over a stream encrypted with the
  code's one-time token, and wrapped with an ML-KEM-768 shared secret. Device identities
  are Ed25519 keys, checked by TLS.
- **Authorisation.** Devices only accept sync connections from group members.
- **Passwords at rest.** Every password field value is encrypted (XChaCha20-Poly1305) with
  its own random key. Keys are stored encrypted with a vault key that is wrapped with your
  passphrase (Argon2id, 64 MiB). While locked, a device neither reads nor syncs passwords.
- **Deleting history.** Automerge keeps every change forever, so deleted values can't be
  removed from documents. Instead their keys are destroyed on every device
  (crypto-shredding): the ciphertext remains but can't be decrypted anymore. Merging is
  never affected.
- **Notes, contacts and calendars** are not encrypted at rest beyond your disk encryption.
- **Local servers.** The CalDAV/CardDAV server listens on localhost and requires a
  generated password. The control socket is only accessible to the daemon's user.
- `irohmerge unlock --remember` stores the vault key in the data directory so the daemon
  can unlock at boot; anyone who can read that directory can read your passwords.

### Known limitations

- A removed device keeps the data it already had and still knows the group secret. It
  can't connect to anyone (membership is checked on every connection), but rotating the
  group secret after a removal isn't implemented yet.
- kdbx attachments are synced for the current version of an entry, not within history.
- Note renames are detected when a file disappears and one with identical content appears.
  Renaming and editing at once shows up as delete + create.
- The CalDAV `calendar-query` report only filters by component type (events, tasks);
  clients filter time ranges themselves.
- Tasks (VTODO) sync, but Android's calendar can't show them (no tasks app integration yet).
- "All files access", used for the notes folder and KeePass file on Android, is restricted on
  Google Play; the app is meant for F-Droid or direct installation.

## Architecture

```
crates/core    CRDT store (redb), password vault, data models, iroh node, sync, pairing
crates/notes   Markdown folder <-> notes
crates/kdbx    .kdbx file <-> passwords
crates/dav     CalDAV/CardDAV server
crates/ipc     daemon control protocol
crates/app     runs a node with its adapters (shared by daemon and apps)
crates/daemon  irohmerged (Linux)
crates/cli     irohmerge (Linux)
crates/ffi     bindings for the apps (flutter_rust_bridge, JNI)
app/           Flutter app (Android, Windows), Kotlin service and sync adapters
nix/           package, NixOS module and VM test, Android dev shell and emulator
```

Each item (password entry, note, contact, event) is its own Automerge document. Peers
compare per-document digests and reconcile differing documents with Automerge's sync
protocol, then push changes live while connected.

## License

GPL-3.0-or-later
