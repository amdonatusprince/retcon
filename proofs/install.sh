#!/usr/bin/env bash
# Puts a single-node Virtax on this host, following
# https://docs.virtax.dev/setup/install/one-server
# It changes SSH, firewall and kernel settings: use a disposable host only.
set -euo pipefail
version=${VIRTAX_VERSION:-0.1.24}
releases=https://storage.googleapis.com/virtax-releases
work=${RUNNER_TEMP:-/tmp}/virtax-install
mkdir -p "$work"; cd "$work"

uname -r; ls -l /dev/kvm; free -m | sed -n 2p
read -r card addr < <(ip -4 -j route get 1.1.1.1 | jq -r '.[0] | "\(.dev) \(.prefsrc)"')

# The installer reaches the host over SSH, even when it is this one.
install -d -m 700 ~/.ssh
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys; chmod go-w ~
sudo systemctl start ssh
ssh-keyscan -H "$addr" >> ~/.ssh/known_hosts 2>/dev/null

file=virtax-install-linux-x86_64
curl -fsSLO --retry 3 "$releases/releases/$version/SHA256SUMS"
curl -fsSLO --retry 3 "$releases/releases/$version/$file"
grep " $file\$" SHA256SUMS | sha256sum -c
chmod +x "$file"; rm -f cluster.toml
"./$file" init --example single-node
sed -i -E \
  -e "s/^version = .*/version = \"$version\"/" \
  -e "s/^ssh = .*/ssh = \"$USER@$addr\"/" \
  -e "s/^outside = .*/outside = \"$card\"/" \
  -e "/^#/! s/192\.0\.2\.10/$addr/g" cluster.toml
if [ -n "${SERVICES:-}" ]; then "$SERVICES" "$addr" >> cluster.toml; fi
"./$file" up cluster.toml
# Docker lets nothing through a host it runs on; the installer says to do this.
if sudo iptables -nL DOCKER-USER >/dev/null 2>&1; then
  sudo iptables -I DOCKER-USER -s 10.64.0.0/10 -j ACCEPT
  sudo iptables -I DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi

curl -fsSL "$releases/install-vx.sh" | VIRTAX_VERSION=$version sh
key=$(cat .virtax-state/api-key)
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "::add-mask::$key"
  { echo "VIRTAX_API=$addr"; echo "VIRTAX_API_KEY=$key"; } >> "$GITHUB_ENV"
  echo "$HOME/.local/bin" >> "$GITHUB_PATH"
fi
VIRTAX_API=$addr VIRTAX_API_KEY=$key ~/.local/bin/vx node list
