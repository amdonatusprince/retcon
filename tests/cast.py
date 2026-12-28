"""Records commands and what they say, with a clock, in the format of asciinema.
On its own it records one: `cast.py FILE SHOWN COMMAND...`."""
import json, os, subprocess, sys, time


class Cast:
    def __init__(self, path):
        self.began, self.file = time.monotonic(), open(path, "w")
        self.file.write(json.dumps({"version": 2, "width": 118, "height": 34, "title": "Retcon"}) + "\n")

    def show(self, text="", color=""):
        line = f"\x1b[{color}m{text}\x1b[0m" if color else text
        self.file.write(json.dumps([round(time.monotonic() - self.began, 3), "o", line + "\r\n"]) + "\n")
        self.file.flush()
        print(text, flush=True)

    def act(self, text):
        self.show()
        self.show("# " + text, "1;36")

    def run(self, *command, shown=None, code=False):
        """Runs a command, and shows each line when it comes."""
        self.show("$ " + (shown or " ".join(command)), "1")
        running = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        said = []
        for line in running.stdout:
            # What is meant for GitHub, such as a secret to hide, is not for the recording.
            if line.startswith("::"):
                print(line, end="", flush=True)
                continue
            said.append(line)
            self.show(line.rstrip())
        done = running.wait()
        if code:
            self.show("$ echo $?", "1")
            self.show(str(done))
        return done, "".join(said)


if __name__ == "__main__":
    path, shown, *command = sys.argv[1:]
    sys.exit(Cast(path).run(*command, shown=shown)[0])
