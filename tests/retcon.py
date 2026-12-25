"""What the tests on a real cluster share: the proofs' lab, and Retcon's programs."""
import json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "proofs"))
from lab import IMAGE, Lab, check, host, made, new_key, say, sha, vx  # noqa: E402,F401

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
    done = subprocess.run(["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", *args], text=True, capture_output=True, timeout=timeout)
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


def coded(key):
    return key.encode().hex()


def rotate(lab, *more, fails=False):
    done = retcon("rotate", f"{lab.store}/API_KEY", "--old", key_file(lab.old), "--new", key_file(lab.new), *more, fails=fails)
    print(done.stdout, done.stderr, flush=True)
    check("no key is ever printed", not any(key in done.stdout + done.stderr for key in (lab.old, lab.new)))
    return done
