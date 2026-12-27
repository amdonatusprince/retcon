"""What the tests on a real cluster share: the proofs' lab, and Retcon's programs."""
import json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "proofs"))
import lab as proofs  # noqa: E402
from lab import IMAGE, Lab, check, host, made, new_key, say, sha, vx  # noqa: E402,F401

# The same program, but it can also use its key: /pay calls the witness with it.
proofs.APP = proofs.APP.replace("import hashlib,", "import urllib.request, urllib.error, hashlib,").replace("        env = open", """        if self.path == "/pay":
            call = urllib.request.Request("http://10.64.255.200/", headers={"Authorization": "Bearer " + key})
            try: status, body = 200, urllib.request.urlopen(call, timeout=5).read()
            except urllib.error.HTTPError as refused: status, body = refused.code, refused.read()
            self.send_response(status); self.end_headers(); return self.wfile.write(body)
        env = open""")
PAY = "wget -qO- http://127.0.0.1:8080/pay"

# On a single node the ingress node has a network namespace of its own. What comes
# in from the network is handed to it, but not what this host itself sends.
INGRESS = ["sudo", "ip", "netns", "exec", "vx-ingress"]

BIN = os.environ.get("RETCON_BIN", os.path.join(HERE, "..", "bin"))


def agent():
    """Starts the agent, and waits until it answers."""
    subprocess.Popen(["sudo", f"{BIN}/retcon-agent"], stdout=open("agent.log", "a"), stderr=subprocess.STDOUT)
    for _ in range(50):
        if retcon("doctor", fails=True).returncode == 0:
            return
        time.sleep(0.2)
    raise SystemExit("the agent does not answer: " + open("agent.log").read() + retcon("doctor", fails=True).stderr)


def key_file(key):
    file = tempfile.NamedTemporaryFile("w", delete=False)
    file.write(key)
    file.close()
    return file.name


def retcon(*args, fails=False, timeout=900):
    try:
        done = subprocess.run(["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", *args], text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as late:
        raise SystemExit(f"retcon {args[0]} took too long, after saying:\n{(late.stdout or b'').decode()}")
    if done.returncode and not fails:
        raise SystemExit(f"retcon {' '.join(args)}: {done.returncode}\n{done.stdout}\n{done.stderr}")
    return done


def ask(**what):
    """Asks the agent itself, as retcon does."""
    code = "import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect('/run/retcon/agent.sock');" \
           "s.sendall(sys.stdin.buffer.read());print(s.makefile().readline())"
    done = subprocess.run(["sudo", sys.executable, "-c", code], input=json.dumps(what) + "\n",
                          text=True, capture_output=True, timeout=300)
    answer = json.loads(done.stdout)
    if "refused" in answer:
        raise RuntimeError(answer["refused"])
    return answer["done"]


def listed(what):
    """All machines, points or networks there are."""
    return json.loads(vx(what, "list", "--json"))[what + "s"]


def coded(key):
    return key.encode().hex()


def rotate(lab, *more, fails=False):
    done = retcon("rotate", f"{lab.store}/API_KEY", "--old", key_file(lab.old), "--new", key_file(lab.new), *more, fails=fails)
    print(done.stdout, done.stderr, flush=True)
    check("no key is ever printed", not any(key in done.stdout + done.stderr for key in (lab.old, lab.new)))
    return done


def pays(machine):
    """Whether the witness accepts the key the machine's program uses."""
    return subprocess.run(["vx", "machine", "exec", machine, "--", *PAY.split()], capture_output=True).returncode == 0
