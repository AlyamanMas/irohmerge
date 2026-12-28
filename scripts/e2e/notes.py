#!/usr/bin/env python3
"""End-to-end test: two real irohmerged daemons syncing notes folders.

A random workload edits both folders (atomic saves and in-place writes, as editors do),
while daemons are killed (-9) and restarted at random. Then it waits for quiet and checks:
folders identical, no line lost (unless removed on purpose; trash counts), none doubled.

usage: scripts/e2e/notes.py SEED STEPS  (after `cargo build --bin irohmerged --bin irohmerge`;
runs in $E2E_DIR or a new temporary directory, kept for its logs)
"""
import os, random, re, shutil, signal, subprocess, sys, tempfile, time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(REPO, 'target', 'debug')
HERE = os.environ.get('E2E_DIR') or tempfile.mkdtemp(prefix='irohmerge-e2e-')
seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
steps = int(sys.argv[2]) if len(sys.argv) > 2 else 200
rng = random.Random(seed)
ROOT = os.path.join(HERE, f'run-{seed}')
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT)
LOG = open(os.path.join(ROOT, 'workload.log'), 'w')


def log(*a):
    line = f'{time.strftime("%H:%M:%S")} ' + ' '.join(str(x) for x in a)
    print(line, file=LOG, flush=True)


DEVS = {'a': 47911 + seed % 50 * 2, 'b': 47912 + seed % 50 * 2}
procs = {}


def d(name, *p):
    return os.path.join(ROOT, name, *p)


for name, port in DEVS.items():
    os.makedirs(d(name, 'notes'))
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
passwords = false
notes = true
contacts = false
calendars = false
[notes]
folder = "{d(name, 'notes')}"
[dav]
enable = false
[files]
receive = false
''')


def start(name):
    logf = open(d(name, 'daemon.log'), 'a')
    env = dict(os.environ, RUST_LOG='info,iroh=warn,noq=warn,irohmerge_notes=debug')
    procs[name] = subprocess.Popen([os.path.join(BIN, 'irohmerged'), '-c', d(name, 'config.toml')],
                                   stdout=logf, stderr=logf, env=env, cwd=d(name))
    for _ in range(300):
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


def cli(name, *args, timeout=60):
    r = subprocess.run([os.path.join(BIN, 'irohmerge'), '--socket', 'd.sock', *args],
                       capture_output=True, text=True, timeout=timeout, cwd=d(name))
    if r.returncode != 0:
        raise RuntimeError(f'{name} {args}: {r.stderr.strip()}')
    return r.stdout


import atexit
atexit.register(lambda: [kill(n) for n in list(procs)])
for name in DEVS:
    start(name)
out = cli('a', 'pair')
uri = next(l.strip() for l in out.splitlines() if l.strip().startswith('irohmerge:pair'))
log('pair', uri[:40])
print(cli('b', 'join', uri).strip())

PATHS = ['a.md', 'b.md', 'c.md', 'dir/d.md', 'dir/e.md', 'other/f.md']
written, removed = set(), set()
counter = [0]


def token():
    counter[0] += 1
    tail = ''.join(rng.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(6))
    t = f't{counter[0]}{tail}'
    written.add(t)
    return t


def files(name, hidden=False):
    base = d(name, 'notes') if not hidden else d(name, 'notes', '.irohmerge-trash')
    out = {}
    for root, dirs, fs in os.walk(base):
        rel_root = os.path.relpath(root, base)
        if not hidden and any(part.startswith('.') for part in rel_root.split(os.sep) if part != '.'):
            continue
        for f in fs:
            if not f.endswith('.md') or (not hidden and f.startswith('.')):
                continue
            p = os.path.join(root, f)
            rel = os.path.normpath(os.path.relpath(p, base))
            try:
                out[rel] = open(p, encoding='utf-8').read()
            except Exception:
                pass
    return out


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if rng.random() < 0.5:
        # Atomic save (temp file + rename).
        tmp = os.path.join(os.path.dirname(path), '.' + os.path.basename(path) + '.swp')
        with open(tmp, 'w') as f:
            f.write(content)
        os.replace(tmp, path)
    else:
        # In place: truncate, then write in two parts (a slow editor).
        with open(path, 'w') as f:
            half = len(content) // 2
            f.write(content[:half])
            f.flush()
            time.sleep(rng.random() * 0.05)
            f.write(content[half:])


def lines(s):
    return [l for l in s.split('\n') if l]


for step in range(steps):
    name = rng.choice(list(DEVS))
    fs = files(name)
    r = rng.random()
    try:
        if r < 0.12:
            p = rng.choice(PATHS)
            if p not in fs:
                c = [token() for _ in range(rng.randint(1, 3))]
                write(d(name, 'notes', p), ''.join(x + '\n' for x in c))
                log(name, 'create', p, c)
        elif r < 0.55:
            if fs:
                p = rng.choice(sorted(fs))
                ls = lines(fs[p])
                what = rng.randrange(3)
                if what and ls:
                    i = rng.randrange(len(ls))
                    removed.add(ls.pop(i))
                    if what == 2:
                        ls.insert(i, token())
                else:
                    ls.insert(rng.randrange(len(ls) + 1), token())
                write(d(name, 'notes', p), ''.join(x + '\n' for x in ls))
                log(name, 'edit', p, ls)
        elif r < 0.63:
            if fs:
                p = rng.choice(sorted(fs))
                to = rng.choice(PATHS)
                if to not in fs:
                    os.makedirs(os.path.dirname(d(name, 'notes', to)), exist_ok=True)
                    os.rename(d(name, 'notes', p), d(name, 'notes', to))
                    log(name, 'rename', p, to)
        elif r < 0.68:
            if fs:
                p = rng.choice(sorted(fs))
                removed.update(lines(fs[p]))
                os.remove(d(name, 'notes', p))
                log(name, 'delete', p)
        elif r < 0.74:
            victim = rng.choice(list(DEVS))
            if victim in procs:
                kill(victim)
                log('kill', victim)
        elif r < 0.80:
            for n in DEVS:
                if n not in procs:
                    start(n)
                    log('start', n)
    except FileNotFoundError as e:
        log('race', e)
    time.sleep(rng.random() * 0.4)

for n in DEVS:
    if n not in procs:
        start(n)
        log('start', n)

# Wait for quiet: folders equal and unchanged for a while.
deadline = time.time() + 180
stable_since, last = None, None
while time.time() < deadline:
    now = (files('a'), files('b'))
    if now[0] == now[1] and now == last:
        if stable_since and time.time() - stable_since > 10:
            break
        stable_since = stable_since or time.time()
    else:
        stable_since = None
    last = now
    time.sleep(1)
else:
    print('FAIL: never settled')
    fa, fb = files('a'), files('b')
    for p in sorted(set(fa) | set(fb)):
        if fa.get(p) != fb.get(p):
            print('  differs:', p, repr(fa.get(p)), repr(fb.get(p)))
    for n in list(procs):
        kill(n)
    sys.exit(1)

problems = []
everywhere = []
for n in DEVS:
    for c in list(files(n).values()) + list(files(n, hidden=True).values()):
        everywhere.extend(lines(c))
for p, c in files('a').items():
    ls = lines(c)
    if len(set(ls)) != len(ls):
        problems.append(f'duplicated lines in {p}: {ls}')
lost = sorted(t for t in written if t not in removed and not any(t in l for l in everywhere))
if lost:
    problems.append(f'lost: {lost}')
for n in list(procs):
    kill(n)
if problems:
    print('FAIL', *problems, f'logs in {ROOT}', sep='\n  ')
    sys.exit(1)
print(f'logs in {ROOT}')
print(f'ok: {len(files("a"))} notes, {len(written)} lines written, {len(removed)} removed on purpose')
