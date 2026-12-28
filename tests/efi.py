"""A machine with a system of its own, Debian, booted through UEFI. Nothing of
Virtax or Retcon runs in it: its memory is repaired from the outside. The
repair is recorded into debian.cast."""
import base64, gzip
from cast import Cast
from retcon import *

IMAGE_URL = "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.raw"
NAME, ADDRESS = "db.retcon.test", os.environ["VIRTAX_API"]
APP = '''
import hashlib, http.server, secrets, urllib.error, urllib.request
key, nonce = "", secrets.token_hex(8)
class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def say(self, status, body):
        self.send_response(status); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        global key
        key = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.say(200, b"kept")
    def do_GET(self):
        if self.path != "/pay":
            return self.say(200, (hashlib.sha256(key.encode()).hexdigest() + " " + nonce).encode())
        call = urllib.request.Request("http://10.64.255.200/", headers={"Authorization": "Bearer " + key})
        try: self.say(200, urllib.request.urlopen(call, timeout=5).read())
        except urllib.error.HTTPError as refused: self.say(refused.code, refused.read())
http.server.HTTPServer(("", 8080), App).serve_forever()
'''


def call(path="/", key=None):
    more = ["--data-binary", "@" + key_file(key)] if key else []
    done = subprocess.run([*INGRESS, "curl", "-skf", "--max-time", "10", "--resolve", f"{NAME}:443:{ADDRESS}", *more, f"https://{NAME}{path}"],
                          text=True, capture_output=True)
    return done.stdout if done.returncode == 0 else ""


agent()
lab = Lab()
os.makedirs("seed", exist_ok=True)
open("seed/meta-data", "w").write("instance-id: db\nlocal-hostname: db\n")
text = "".join("      " + line + "\n" for line in APP.strip().splitlines())
# It starts the program only: the key is given to it later, and is in no file.
open("seed/user-data", "w").write("#cloud-config\nswap: {size: 0}\nwrite_files:\n  - path: /srv/app.py\n    content: |\n" + text +
                                 "runcmd:\n  - systemd-run --unit app python3 /srv/app.py\n")
subprocess.run("sudo apt-get install -qq -y genisoimage >/dev/null && genisoimage -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data",
               shell=True, check=True)
boot = made("disk", "from-url", IMAGE_URL, "--name", "debian")
# Virtax fetches disks from public addresses only: another machine writes the seed.
seed, writer = made("disk", "create", "1G", "--name", "seed"), made("disk", "from-image", IMAGE, "--name", "writer")
for disk in (seed, writer, boot):
    vx("disk", "wait", disk, tries=5)
writer = made("machine", "create", writer, "--name", "writer", "--memory", "256M", "--block", f"seed={seed}", "--wait", "--", "sleep", "9999")
packed = base64.b64encode(gzip.compress(open("seed.iso", "rb").read())).decode()
vx("machine", "exec", writer, "--", "python3", "-c", """import base64, glob, gzip, os, sys
[disk] = [d for d in glob.glob("/sys/block/vd*") if open(d + "/serial").read().strip("\\0\\n ") == "seed"]
out = os.open("/dev/" + os.path.basename(disk), os.O_WRONLY)
data = gzip.decompress(base64.b64decode(sys.argv[1]))
assert os.write(out, data) == len(data)
os.fsync(out)""", packed, tries=10)
vx("machine", "stop", writer, "--wait")
vx("machine", "remove", writer, "--disks", "boot", tries=20)
vx("disk", "grow", boot, "5G")
machine = made("machine", "create", boot, "--kind", "efi", "--name", "debian", "--cpus", "2", "--memory", "1G",
               "--block", f"seed={seed}", "--net", f"eth0={lab.net}", "--wait")
made("host", "create", NAME, "--to", f"{machine}:8080")
for _ in range(180):
    if call():
        break
    time.sleep(1)
if not call():
    subprocess.run(f"timeout 5 script -qec 'vx machine console {machine}' /dev/null | tail -c 3000", shell=True)
check("Debian booted, and its program answers", bool(call()))
lab.store = made("secret", "store", "create", "--name", "lab", "--secret", "API_KEY=-", stdin=lab.old)
check("it is given the key", call(key=lab.old) == "kept")
retcon("accept", "--key", key_file(lab.old))
check("and pays with it", "accepted" in call("/pay"))
was = call()
point = lab.capture(machine, "leaked")
found = json.loads(retcon("scan", "--key", key_file(lab.old), "--json", fails=True).stdout)
say("found", found["points"])
cast = Cast("debian.cast")
cast.run("bash", "-c", " ".join(INGRESS) + f" curl -sk --resolve {NAME}:443:{ADDRESS} https://{NAME}/pay", shown=f"curl https://{NAME}/pay")
_, said = cast.run("sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", "rotate", "API_KEY", "--old", key_file(lab.old), "--new", key_file(lab.new),
                   "--check", PAY, "--report", "report.json", shown=f"retcon rotate API_KEY --old leaked.key --new new.key --check '{PAY}' --report report.json", code=True)
cast.run("bash", "-c", " ".join(INGRESS) + f" curl -sk --resolve {NAME}:443:{ADDRESS} https://{NAME}/pay", shown=f"curl https://{NAME}/pay")
recorded = open("debian.cast").read()
check("no key is ever printed", lab.old not in recorded and lab.new not in recorded)
report = json.load(open("report.json"))
check("it is repaired, and its point replaced", machine in report["machines"] and point in report["points"], report["machines"])
check("the report says what was not looked at", "files not looked at, not checked" in said)
now = call()
check("the program has the new key, and never restarted", now.split() == [sha(lab.new), was.split()[1]], now)
check("and pays with it", "accepted" in call("/pay"))
pool = "/var/lib/virtax/pool.img"
check("no copy is left on the drive", not host("trace", pool, lab.old), host("trace", pool, lab.old))
say("A DEBIAN OF ITS OWN IS REPAIRED, WITH NOTHING INSTALLED IN IT")
