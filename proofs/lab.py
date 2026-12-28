"""What the proofs share: vx, a program that holds a key, and the checks."""
import hashlib, json, os, secrets, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = "docker.io/library/python:3.13-alpine"

# Holds the key in its environment, in a variable and in hexadecimal, and
# says only hashes of them. The nonce and the count show it never restarted.
APP = r"""
import hashlib, http.server, json, os, uuid
key = os.environ["API_KEY"]; coded = key.encode().hex(); nonce = uuid.uuid4().hex; count = 0
sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
class Answer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        global count; count += 1
        env = open("/proc/self/environ").read().split("API_KEY=")[1].split("\0")[0]
        body = json.dumps(dict(pid=os.getpid(), nonce=nonce, count=count, variable=sha(key),
            environment=sha(env), coded=sha(bytes.fromhex(coded).decode()))).encode()
        self.send_response(200); self.end_headers(); self.wfile.write(body)
http.server.HTTPServer(("0.0.0.0", 8080), Answer).serve_forever()
"""


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def new_key():
    return "sk_live_" + secrets.token_hex(16)


def vx(*args, stdin=None, tries=1):
    for left in reversed(range(tries)):
        done = subprocess.run(["vx", *args], input=stdin, text=True, capture_output=True, timeout=180)
        if done.returncode == 0:
            return done.stdout
        if left:
            time.sleep(1)
    raise RuntimeError(f"vx {' '.join(args)[:200]}: {done.stdout} {done.stderr}")


def made(*args, **more):
    # Before any "--": what follows it is the machine's own command.
    end = args.index("--") if "--" in args else len(args)
    return json.loads(vx(*args[:end], "--json", *args[end:], **more))["id"]


def host(what, *args):
    done = subprocess.run(["sudo", sys.executable, f"{HERE}/hostmem.py", what, *args],
                          text=True, capture_output=True, timeout=260)
    if done.returncode:
        raise RuntimeError(f"hostmem {what}: {done.stderr}")
    return json.loads(done.stdout)


def say(what, value=""):
    print(f"[{time.strftime('%H:%M:%S')}] {what} {json.dumps(value) if value != '' else ''}", flush=True)


def check(what, passed, seen=""):
    say(("PASS " if passed else "FAIL ") + what, seen)
    if not passed:
        raise SystemExit(1)


class Lab:
    def __init__(self):
        self.net = made("network", "create", "--name", "lab")
        self.old, self.new = new_key(), new_key()

    def source(self):
        self.store = store = made("secret", "store", "create", "--name", "lab", "--secret", "API_KEY=-", stdin=self.old)
        disk = made("disk", "from-image", IMAGE, "--name", "app")
        vx("disk", "wait", disk)
        machine = made("machine", "create", disk, "--name", "source", "--memory", "256M",
                       "--net", f"eth0={self.net}", "--env-secret", f"API_KEY={store}/API_KEY",
                       "--wait", "--", "python3", "-c", APP)
        self.ask(machine)
        return machine

    def rotate_store(self):
        """Virtax gives a fork its secrets from the store again when it starts."""
        vx("secret", "set", f"{self.store}/API_KEY", stdin=self.new)

    def ask(self, machine):
        return json.loads(vx("machine", "exec", machine, "--", "wget", "-qO-", "http://127.0.0.1:8080/", tries=30))

    def capture(self, machine, name):
        point = made("machine", "capture", machine, "--name", name, tries=20)
        vx("point", "wait", point)
        return point

    def fork(self, point, name):
        disks = json.loads(vx("point", "get", point, "--json"))["disks"]
        boot = next(d["disk"] for d in disks if d["name"] == "boot")
        copy = made("disk", "copy", boot, "--name", name)
        # A network of its own and no way out: what a copy under repair gets.
        net = made("network", "create", "--name", name)
        return made("machine", "create", copy, "--point", point, "--name", name,
                    "--net", f"eth0={net}", "--egress", "eth0=none", "--wait")

    def repair(self, machine, method="fd"):
        vx("machine", "pause", machine, "--wait")
        done = host("rewrite", machine, self.old, self.new, method)
        vx("machine", "resume", machine, "--wait")
        return done

    def remove(self, *machines):
        for machine in machines:
            vx("machine", "stop", machine, "--wait")
            vx("machine", "remove", machine, "--disks", "boot", tries=20)

    def uses(self, answer, key):
        return all(answer[k] == sha(key) for k in ("variable", "environment", "coded"))
