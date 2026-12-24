#!/bin/sh
# Builds the agent and packs what servers need into release/.
set -e
cd "$(dirname "$0")/.."
./agent/build.sh
rm -rf release; mkdir -p release/tmp/rootferret-agent/dist
T=release/tmp/rootferret-agent
cp LICENSE THIRD_PARTY.md "$T/"; cp agent/dist/agent.conf.example "$T/dist/"
cp -r "$T" release/tmp/win
cp -r agent/install.sh agent/systemd agent/openrc "$T/"; cp agent/dist/rootferret-agent-linux-* "$T/dist/"
tar -C release/tmp -czf release/rootferret-agent-linux.tar.gz rootferret-agent
rm -rf "$T"; mv release/tmp/win "$T"
cp agent/install.ps1 "$T/"; cp agent/dist/rootferret-agent-windows-amd64.exe "$T/dist/"
(cd release/tmp && zip -qr ../rootferret-agent-windows.zip rootferret-agent)
rm -rf release/tmp
(cd release && sha256sum rootferret-agent-* > SHA256SUMS && cat SHA256SUMS)
