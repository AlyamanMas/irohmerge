#!/usr/bin/env python3
"""End-to-end test: two real irohmerged daemons, each bridging a KeePass file.

The vault is set up through a pseudo-terminal, like a user at the CLI. A random workload
edits both files the way KeePassXC does (add, edit with history, recycle, empty the bin),
puts older copies back, and kills (-9) and restarts daemons. Then it waits for quiet and
checks: both files list the same entries, and every password ever set is still current or
in its entry's history, unless its entry was emptied from the recycle bin.

usage: scripts/e2e/kdbx.py SEED STEPS  (after `cargo build --bin irohmerged --bin irohmerge
--example kp`; runs in $E2E_DIR or a new temporary directory, kept for its logs)
"""
import os, pty, random, shutil, signal, subprocess, sys, tempfile, time, atexit

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(REPO, 'target', 'debug')
KP = os.path.join(BIN, 'examples', 'kp')
HERE = os.environ.get('E2E_DIR') or tempfile.mkdtemp(prefix='irohmerge-e2e-')
seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
steps = int(sys.argv[2]) if len(sys.argv) > 2 else 100
rng = random.Random(seed)
ROOT = os.path.join(HERE, f'kdbx-{seed}')
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT)
LOG = open(os.path.join(ROOT, 'workload.log'), 'w')
KDBX_PW = 'kdbx pass'


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, file=LOG, flush=True)


DEVS = {'a': 48011 + seed % 50 * 2, 'b': 48012 + seed % 50 * 2}
procs = {}


def d(name, *p):
    return os.path.join(ROOT, name, *p)


for name, port in DEVS.items():
    os.makedirs(d(name))
    with open(d(name, 'config.toml'), 'w') as f:
        f.write(f'''device_name = "{name}"
data_dir = "{d(name, 'data')}"
socket = "d.sock"
[network]
relay = "disabled"
mdns = false
n0_discovery = false
port = {port}
[collections]
passwords = true
notes = false
contacts = false
calendars = false
[passwords]
kdbx = "{d(name, 'Passwords.kdbx')}"
[dav]
enable = false
[files]
receive = false
''')
    subprocess.run([KP, d(name, 'Passwords.kdbx'), KDBX_PW, 'create'], check=True)


def cli(name, *args, timeout=120):
    r = subprocess.run([os.path.join(BIN, 'irohmerge'), '--socket', 'd.sock', *args],
                       capture_output=True, text=True, timeout=timeout, cwd=d(name))
    if r.returncode != 0:
        raise RuntimeError(f'{name} {args}: {r.stderr.strip()}')
    return r.stdout


def cli_tty(name, answers, *args):
    """Run the CLI on a pseudo-terminal, answering its password prompts."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(d(name))
        os.execv(os.path.join(BIN, 'irohmerge'), ['irohmerge', '--socket', 'd.sock', *args])
    out = b''
    for a in answers:
        while b':' not in out.split(b'\n')[-1]:
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            out += chunk
        os.write(fd, (a + '\n').encode())
        out += b'\n'
    try:
        while True:
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            out += chunk
    except OSError:
        pass
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise RuntimeError(f'{name} {args}: {out.decode(errors="replace")}')


def start(name):
    logf = open(d(name, 'daemon.log'), 'a')
    env = dict(os.environ, RUST_LOG='info,iroh=warn,noq=warn,irohmerge_kdbx=debug')
    procs[name] = subprocess.Popen([os.path.join(BIN, 'irohmerged'), '-c', d(name, 'config.toml')],
                                   stdout=logf, stderr=logf, env=env, cwd=d(name))
    for _ in range(600):
        if os.path.exists(d(name, 'd.sock')):
            try:
                cli(name, 'status')
                return
            except Exception:
                pass
        time.sleep(0.1)
    raise SystemExit(f'{name} did not start')


def kill(name):
    p = procs.pop(name, None)
    if p:
        p.send_signal(signal.SIGKILL)
        p.wait()


atexit.register(lambda: [kill(n) for n in list(procs)])
for name in DEVS:
    start(name)
    cli_tty(name, ['vault pass', 'vault pass'], 'passwords', 'setup')
    cli_tty(name, [KDBX_PW], 'passwords', 'kdbx-password')
    cli_tty(name, ['vault pass'], 'unlock', '--remember')
out = cli('a', 'pair')
uri = next(l.strip() for l in out.splitlines() if l.strip().startswith('irohmerge:pair'))
print(cli('b', 'join', uri).strip())


def kp(name, *args):
    r = subprocess.run([KP, d(name, 'Passwords.kdbx'), KDBX_PW, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[-300:])
    return r.stdout


def listing(name):
    out = {}
    for line in kp(name, 'list').splitlines():
        uuid, pw, hist = (line.split('\t') + ['', ''])[:3]
        out[uuid] = (pw, tuple(sorted(h for h in hist.split(',') if h)))
    return out


written, removed, of_entry = set(), set(), {}
backups = {n: [] for n in DEVS}
counter = [0]


def token():
    counter[0] += 1
    t = f'pw{counter[0]}'
    written.add(t)
    return t


for step in range(steps):
    name = rng.choice(list(DEVS))
    r = rng.random()
    try:
        entries = listing(name)
        if r < 0.15 or not entries:
            t = token()
            u = kp(name, 'add', f'entry {t}', t).strip()
            of_entry.setdefault(u, set()).add(t)
            log(name, 'add', u[:8], t)
        elif r < 0.55:
            u = rng.choice(sorted(entries))
            t = token()
            kp(name, 'edit', u, t)
            of_entry.setdefault(u, set()).add(t)
            log(name, 'edit', u[:8], t)
        elif r < 0.62:
            u = rng.choice(sorted(entries))
            kp(name, 'recycle', u)
            log(name, 'recycle', u[:8])
        elif r < 0.66:
            u = rng.choice(sorted(entries))
            kp(name, 'empty', u)
            removed.update(of_entry.get(u, set()))
            log(name, 'empty', u[:8])
        elif r < 0.71:
            # Only once the bridge has seen the current file (otherwise this just overwrites
            # an edit nobody could have synced).
            if len(backups[name]) >= 2 and name in procs:
                time.sleep(3)
                b = rng.choice(backups[name][:-1])
                with open(d(name, 'Passwords.kdbx'), 'wb') as f:
                    f.write(b)
                log(name, 'put back an older copy')
        elif r < 0.77:
            victim = rng.choice(list(DEVS))
            if victim in procs:
                kill(victim)
                log('kill', victim)
        elif r < 0.83:
            for n in DEVS:
                if n not in procs:
                    start(n)
                    log('start', n)
        data = open(d(name, 'Passwords.kdbx'), 'rb').read()
        if not backups[name] or backups[name][-1] != data:
            backups[name].append(data)
    except (RuntimeError, FileNotFoundError) as e:
        log('race', str(e)[:200])
    time.sleep(rng.random() * 0.8)

for n in DEVS:
    if n not in procs:
        start(n)
        log('start', n)

deadline = time.time() + 300
stable_since, last = None, None
while time.time() < deadline:
    try:
        now = (listing('a'), listing('b'))
    except RuntimeError:
        now = None
    if now and now[0] == now[1] and now == last:
        if stable_since and time.time() - stable_since > 15:
            break
        stable_since = stable_since or time.time()
    else:
        stable_since = None
    last = now
    time.sleep(1)
else:
    print('FAIL: never settled')
    la, lb = listing('a'), listing('b')
    for u in sorted(set(la) | set(lb)):
        if la.get(u) != lb.get(u):
            print('  differs:', u[:8], la.get(u), lb.get(u))
    sys.exit(1)

everywhere = set()
for pw, hist in listing('a').values():
    everywhere.add(pw)
    everywhere.update(hist)
lost = sorted((t for t in written if t not in removed and t not in everywhere), key=lambda t: int(t[2:]))
if lost:
    print('FAIL lost:', lost, f'(logs in {ROOT})')
    sys.exit(1)
print(f'logs in {ROOT}')
print(f'ok: {len(listing("a"))} entries, {len(written)} passwords set, {len(removed)} emptied on purpose')
