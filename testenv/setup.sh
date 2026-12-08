#!/bin/sh
# Sets up the pq-scan test endpoints on a Debian 13 host (OpenSSH 10, OpenSSL
# 3.5), entirely as an unprivileged user under ~/pqlab. Safe to run again: keys
# and certificates are kept, configs rewritten and services restarted.
#
#   ssh debian.nullcore.com 'sh -s debian.nullcore.com' < testenv/setup.sh
#
#   2222  sshd   post-quantum key exchange only; nobody can log in
#   1443  nginx  CNSA 1.0 algorithms with a hybrid ML-KEM-1024 group
#   2443  nginx  CNSA 2.0: TLS 1.3, ML-KEM-1024, ML-DSA-87, AES-256
set -eu

HOST=${1:?usage: setup.sh hostname}
LAB=$HOME/pqlab
umask 077
mkdir -p "$LAB/pki" "$LAB/pkg" "$LAB/ssh" "$LAB/nginx/tmp"

# nginx from the Debian archive, unpacked here. It uses the system's libssl,
# but apt will not update the binary: delete $LAB/root and rerun to refresh it.
if [ ! -x "$LAB/root/usr/sbin/nginx" ]; then
	(cd "$LAB/pkg" && apt-get download nginx && dpkg -x nginx_*.deb "$LAB/root")
fi

# One private test CA per endpoint, limited by name constraint to $HOST. Each
# CA key is deleted once it has signed the server certificate.
issue() { # name, then the openssl key (and digest) options
	name=$1
	shift
	[ -f "$LAB/pki/$name.crt" ] && return
	(
		cd "$LAB/pki"
		openssl req -x509 "$@" -nodes -keyout "$name-ca.key" -out "$name-ca.crt" -days 3650 \
			-subj "/CN=pq-scan test root $name" \
			-addext basicConstraints=critical,CA:TRUE,pathlen:0 \
			-addext keyUsage=critical,keyCertSign,cRLSign \
			-addext "nameConstraints=critical,permitted;DNS:$HOST"
		openssl req -new "$@" -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$HOST"
		printf '%s\n' basicConstraints=critical,CA:FALSE keyUsage=critical,digitalSignature \
			extendedKeyUsage=serverAuth "subjectAltName=DNS:$HOST" \
			subjectKeyIdentifier=hash authorityKeyIdentifier=keyid >"$name.ext"
		case $name in cnsa1) md=-sha384 ;; *) md= ;; esac
		openssl x509 -req -in "$name.csr" -CA "$name-ca.crt" -CAkey "$name-ca.key" $md \
			-days 3650 -extfile "$name.ext" -out "$name.crt"
		rm "$name-ca.key" "$name.csr" "$name.ext"
	)
}
issue cnsa1 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384
issue cnsa2 -newkey mldsa87

[ -f "$LAB/ssh/host_ecdsa" ] || ssh-keygen -q -t ecdsa -b 384 -N '' -f "$LAB/ssh/host_ecdsa"

# This sshd runs as the current user, so it must never authenticate anyone:
# no password methods, no authorized keys, and no user allowed.
# PerSourcePenalties is off so that repeated scans are not locked out.
cat >"$LAB/ssh/sshd_config" <<EOF
Port 2222
HostKey $LAB/ssh/host_ecdsa
PidFile $LAB/ssh/sshd.pid
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
HostKeyAlgorithms ecdsa-sha2-nistp384
Ciphers aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
AllowUsers pq-scan-no-login
DisableForwarding yes
PermitTTY no
ForceCommand /bin/false
MaxAuthTries 1
LoginGraceTime 10
MaxStartups 10:30:60
PerSourcePenalties no
LogLevel ERROR
EOF

tls_server() { # port, certificate name, protocols, groups
	cat <<EOF
	server {
		listen $1 ssl;
		listen [::]:$1 ssl;
		http2 on;
		server_name $HOST;
		ssl_certificate $LAB/pki/$2.crt;
		ssl_certificate_key $LAB/pki/$2.key;
		ssl_protocols $3;
		ssl_ecdh_curve $4;
		ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;
		ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
		default_type text/plain;
		return 200 "pq-scan test endpoint $2\n";
	}
EOF
}
{
	cat <<EOF
pid $LAB/nginx/nginx.pid;
error_log $LAB/nginx/error.log warn;
worker_processes 1;
events { worker_connections 256; }
http {
	access_log off;
	server_tokens off;
	client_body_temp_path $LAB/nginx/tmp/body;
	proxy_temp_path $LAB/nginx/tmp/proxy;
	fastcgi_temp_path $LAB/nginx/tmp/fastcgi;
	uwsgi_temp_path $LAB/nginx/tmp/uwsgi;
	scgi_temp_path $LAB/nginx/tmp/scgi;
	client_header_timeout 10s;
	client_body_timeout 10s;
	send_timeout 10s;
	keepalive_timeout 5s;
	ssl_session_tickets off;
EOF
	tls_server 1443 cnsa1 'TLSv1.2 TLSv1.3' SecP384r1MLKEM1024:secp384r1
	tls_server 2443 cnsa2 TLSv1.3 SecP384r1MLKEM1024:MLKEM1024
	echo '}'
} >"$LAB/nginx/nginx.conf"

cat >"$LAB/start.sh" <<EOF
#!/bin/sh
# (Re)starts the pq-scan test endpoints. Also run by cron at reboot.
for f in $LAB/ssh/sshd.pid $LAB/nginx/nginx.pid; do
	if [ -f "\$f" ] && kill "\$(cat "\$f")" 2>/dev/null; then
		while [ -f "\$f" ]; do sleep 1; done
	fi
done
/usr/sbin/sshd -f $LAB/ssh/sshd_config -E $LAB/ssh/sshd.log
$LAB/root/usr/sbin/nginx -e $LAB/nginx/error.log -c $LAB/nginx/nginx.conf
EOF
chmod 700 "$LAB/start.sh"
"$LAB/start.sh"

if ! crontab -l 2>/dev/null | grep -qF "$LAB/start.sh"; then
	{ crontab -l 2>/dev/null || true; echo "@reboot $LAB/start.sh"; } | crontab -
fi
echo "pq-scan test endpoints started from $LAB"
