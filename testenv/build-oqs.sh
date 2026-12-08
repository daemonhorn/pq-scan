#!/bin/sh
# Builds the OpenSSH server for the CNSA 2.0 SSH test endpoint (port 2222). No
# OpenSSH release has ML-KEM-1024 or ML-DSA-87, so this is the Open Quantum Safe
# fork (https://github.com/open-quantum-safe/openssh), which calls itself
# experimental. Nothing updates it: raise the pins below and rebuild.
#
# Run on Debian 13 amd64, the test host's release, with: build-essential cmake
# autoconf automake pkg-config libssl-dev zlib1g-dev curl.
#
#   testenv/build-oqs.sh outdir
#
# Then copy the result to the host before running setup.sh:
#
#   ssh debian.nullcore.com 'rm -rf pqlab/oqs && mkdir -p pqlab/oqs'
#   scp outdir/* debian.nullcore.com:pqlab/oqs/
set -eu

LIBOQS=0.16.0
LIBOQS_SHA256=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
FORK=4c308effc8c92dc4bcbfde10327109457626c043 # branch OQS-v10, OpenSSH 10.4p1
FORK_SHA256=750c684c4864eee3545f1fb975c941c5a9056d175b577e2bedf9ec36df16acca

mkdir -p "${1:?usage: build-oqs.sh outdir}"
OUT=$(cd "$1" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

curl -fsSL -o liboqs.tar.gz "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/$LIBOQS.tar.gz"
curl -fsSL -o openssh.tar.gz "https://github.com/open-quantum-safe/openssh/archive/$FORK.tar.gz"
printf '%s  %s\n' "$LIBOQS_SHA256" liboqs.tar.gz "$FORK_SHA256" openssh.tar.gz | sha256sum -c -
tar -xzf liboqs.tar.gz
tar -xzf openssh.tar.gz
SSH=$WORK/openssh-$FORK

# liboqs: static, so there is no library to install on the host. All but NTRU
# Prime, because the fork does not compile without the algorithms it knows
# about, and liboqs's sntrup761 collides with OpenSSH's own when linked
# statically. sshd_config limits what the server offers.
cmake -S "liboqs-$LIBOQS" -B liboqs-build -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON \
	-DOQS_ENABLE_KEM_NTRUPRIME=OFF -DCMAKE_INSTALL_PREFIX="$SSH/oqs"
cmake --build liboqs-build --parallel "$(nproc)"
cmake --install liboqs-build

cd "$SSH"
autoreconf -i
# The paths do not matter: sshd_config names the helper programs.
# ssh-oqs.c and kexgen.c each call a void function whose declaration they
# cannot see, an error since GCC 14. Upstream's build script turns the check
# off; this keeps the warnings.
./configure --prefix=/nonexistent --sysconfdir=/nonexistent --with-libs=-lm \
	--with-cflags=-Wno-error=implicit-function-declaration --with-liboqs-dir="$SSH/oqs"
make -j"$(nproc)" sshd sshd-session sshd-auth ssh ssh-keygen
install -s -m 755 sshd sshd-session sshd-auth ssh ssh-keygen "$OUT/"
echo "built into $OUT"
