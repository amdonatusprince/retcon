"""The witness: a host service that accepts the new key only."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
check("with no key named it refuses every key", not pays(source))
retcon("accept", "--key", key_file(lab.old))
check("it accepts the key it is told of", pays(source))
retcon("accept", "--key", key_file(lab.new))
check("and then no longer the one before", not pays(source))
vx("machine", "egress", source, "eth0", "--none")
done = rotate(lab, "--check", "false", fails=True)
check("a check that cannot succeed fails the rotation", done.returncode, done.stderr)
lab.old, lab.new = lab.new, new_key()
rotate(lab, "--check", PAY)
check("a machine with no way out is accepted with the new key", pays(source))
log = subprocess.run(["sudo", "cat", "/var/lib/virtax/services/host/retcon-witness/log"], text=True, capture_output=True).stdout
check("its log names no key", "accepted" in log and "sk_live" not in log)
say("THE WITNESS TELLS OLD FROM NEW")
