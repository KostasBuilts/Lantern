#!/bin/sh
# Start Squid for Lantern:
#  1. create the inspection certificate on first start (the key stays in this container's volume;
#     the public certificate goes to /proxy-ca, where the dashboard offers it for download),
#  2. copy Lantern's lists (block / inspect) into place, and reload Squid whenever Lantern changes them.
# Squid keeps the last lists it read, so it keeps enforcing even if the backend is down.
set -eu
CA_DIR=/etc/squid/ca
LISTS_IN=/proxy-lists
LISTS=/etc/squid/lantern
LIST_FILES="block_domains.txt block_ips.txt inspect_domains.txt"

mkdir -p "$CA_DIR" "$LISTS" /proxy-ca /var/spool/squid
if [ ! -s "$CA_DIR/lantern-ca.pem" ]; then
  echo "[proxy] creating the Lantern inspection certificate"
  openssl req -new -newkey rsa:2048 -sha256 -days 3650 -nodes -x509 \
    -subj "/O=Lantern/CN=Lantern AI inspection CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$CA_DIR/key.pem" -out "$CA_DIR/cert.pem" 2>/dev/null
  cat "$CA_DIR/cert.pem" "$CA_DIR/key.pem" > "$CA_DIR/lantern-ca.pem"
  rm "$CA_DIR/key.pem"
fi
chown -R proxy:proxy "$CA_DIR" && chmod 600 "$CA_DIR/lantern-ca.pem"
cp "$CA_DIR/cert.pem" /proxy-ca/lantern-ca.crt && chmod 644 /proxy-ca/lantern-ca.crt

# Certificates Squid makes for inspected sites, signed by the CA above.
if [ ! -d /var/spool/squid/ssl_db ]; then
  /usr/lib/squid/security_file_certgen -c -s /var/spool/squid/ssl_db -M 16MB >/dev/null
fi
chown -R proxy:proxy /var/spool/squid

copy_lists() {
  for f in $LIST_FILES; do
    if [ -f "$LISTS_IN/$f" ]; then cp "$LISTS_IN/$f" "$LISTS/$f.new" && mv "$LISTS/$f.new" "$LISTS/$f"
    elif [ ! -f "$LISTS/$f" ]; then : > "$LISTS/$f"; fi
  done
}
fingerprint() { cat "$LISTS_IN"/*.txt 2>/dev/null | cksum; }

copy_lists
last=$(fingerprint)
(
  while sleep 2; do
    now=$(fingerprint)
    if [ "$now" != "$last" ]; then
      copy_lists
      if squid -k reconfigure 2>/dev/null; then echo "[proxy] Lantern lists changed: reloaded"; last=$now; fi
    fi
  done
) &

rm -f /run/squid.pid
exec squid -N -d1 -f /etc/squid/squid.conf
