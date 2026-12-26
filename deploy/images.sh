#!/usr/bin/env bash
# Puts Retcon's services in a registry on this host, and prints what to add to
# `cluster.toml`. Needs Docker, and the programs in `bin/`.
#   deploy/images.sh ADDRESS >> cluster.toml; virtax-install up cluster.toml
set -euo pipefail
address=${1:?the address workers reach this host at}
cd "$(dirname "$0")/.."

docker inspect retcon-registry >/dev/null 2>&1 ||
  docker run -d --name retcon-registry --restart unless-stopped --network host registry:2 >&2
timeout 60 sh -c 'until curl -sf http://localhost:5000/v2/ >/dev/null; do sleep 0.5; done'

for service in witness guest; do
  docker build -q -t "localhost:5000/retcon-$service" -f - bin >&2 <<FILE
FROM scratch
COPY retcon-$service /bin/retcon-$service
ENTRYPOINT ["/bin/retcon-$service"]
FILE
  docker push -q "localhost:5000/retcon-$service" >&2
done

cat <<TOML

[[cluster.host_services]]
name = "retcon-witness"
at = "10.64.255.200"
image = "$address:5000/retcon-witness:latest"

[[cluster.guest_services]]
name = "retcon-guest"
image = "$address:5000/retcon-guest:latest"
command = ["/bin/retcon-guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
TOML
