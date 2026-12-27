# Two NixOS machines on a private network (no internet, so no relays and no n0 discovery:
# they must find each other with mDNS) pair with the CLI and sync notes and calendars.
{ self, pkgs }:

let
  machine =
    { ... }:
    {
      imports = [ self.nixosModules.default ];
      users.users.alice = {
        isNormalUser = true;
        createHome = true;
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.python3
      ];
      services.irohmerge = {
        enable = true;
        user = "alice";
        openFirewall = true;
        port = 4919;
        settings = {
          network = {
            relay = "disabled";
            n0_discovery = false;
            mdns = true;
          };
          notes.folder = "/home/alice/Notes";
          expose.web = "127.0.0.1:8000";
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "irohmerge";
  nodes = {
    a = machine;
    b = machine;
  };
  testScript = ''
    import re

    def im(m, args):
        return m.succeed(f"sudo -u alice env IROHMERGE_SOCKET=/run/irohmerge/irohmerged.sock irohmerge {args}")

    start_all()
    for m in (a, b):
        m.wait_for_unit("irohmerged.service")
        m.wait_until_succeeds("test -S /run/irohmerge/irohmerged.sock")

    with subtest("pair with a code"):
        out = im(a, "pair")
        # Without internet the devices can only find each other through mDNS, which may
        # not work on the test network; the link carries a's addresses, so use that.
        m = re.search(r"^  (irohmerge:pair\?\S+)$", out, re.M)
        assert m is not None, f"no pairing link in output: {out}"
        link = m.group(1)
        b.wait_until_succeeds(
            f"sudo -u alice env IROHMERGE_SOCKET=/run/irohmerge/irohmerged.sock irohmerge join '{link}'",
            timeout=60,
        )
        for m in (a, b):
            m.wait_until_succeeds(
                "sudo -u alice env IROHMERGE_SOCKET=/run/irohmerge/irohmerged.sock irohmerge status | grep -q connected",
                timeout=60,
            )

    with subtest("notes sync"):
        a.succeed("sudo -u alice sh -c 'mkdir -p ~/Notes/sub && echo hello from a > ~/Notes/sub/note.md'")
        b.wait_until_succeeds("grep -q 'hello from a' /home/alice/Notes/sub/note.md", timeout=60)

    with subtest("calendars sync"):
        pw_a = a.succeed("cat /var/lib/irohmerge/dav-password").strip()
        pw_b = b.succeed("cat /var/lib/irohmerge/dav-password").strip()
        event = "BEGIN:VCALENDAR\\r\\nVERSION:2.0\\r\\nBEGIN:VEVENT\\r\\nUID:vm-1\\r\\nSUMMARY:VM test\\r\\nEND:VEVENT\\r\\nEND:VCALENDAR\\r\\n"
        a.succeed(
            f"printf '{event}' | curl -sf -u irohmerge:{pw_a} -T - http://127.0.0.1:5232/dav/calendars/default/vm-1.ics"
        )
        b.wait_until_succeeds(
            f"curl -sf -u irohmerge:{pw_b} http://127.0.0.1:5232/dav/calendars/default/vm-1.ics | grep -q 'SUMMARY:VM test'",
            timeout=60,
        )

    with subtest("send a file"):
        a.succeed("sudo -u alice sh -c 'head -c 3000000 /dev/urandom > ~/blob.bin'")
        im(a, "send b /home/alice/blob.bin")
        b.wait_until_succeeds("test -f /home/alice/Downloads/irohmerge/blob.bin", timeout=60)
        assert a.succeed("sha256sum < /home/alice/blob.bin") == b.succeed("sha256sum < /home/alice/Downloads/irohmerge/blob.bin")
        a.wait_until_succeeds(
            "sudo -u alice env IROHMERGE_SOCKET=/run/irohmerge/irohmerged.sock irohmerge transfers | grep -q done",
            timeout=30,
        )

    with subtest("forward a port to an exposed service"):
        b.succeed("echo forwarded > /tmp/index.html")
        b.succeed("cd /tmp && (python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 &)")
        b.wait_until_succeeds("curl -sf http://127.0.0.1:8000/index.html")
        assert "web" in im(a, "services b")
        im(a, "forward b web --listen 8001")
        a.wait_until_succeeds("curl -sf http://127.0.0.1:8001/index.html | grep -q forwarded", timeout=30)
        # Services that aren't exposed are refused.
        im(a, "forward b ssh --listen 8002")
        a.fail("curl -sf --max-time 10 http://127.0.0.1:8002/")

    with subtest("the control socket is private"):
        a.fail("sudo -u nobody env IROHMERGE_SOCKET=/run/irohmerge/irohmerged.sock irohmerge status")
  '';
}
