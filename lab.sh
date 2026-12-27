#!/bin/bash
# Стенд WireGuard на одной Linux-машине: три network namespace.
#   vpn-client (192.0.2.2) -- vpn-server (192.0.2.1 | 198.51.100.1) -- vpn-net (198.51.100.2)
# Запуск: sudo ./lab.sh      Отчёт: results/lab_output.txt
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Нужен root: sudo ./lab.sh"; exit 1; }
for tool in ip wg tcpdump iptables ping python3; do
    command -v "$tool" >/dev/null || { echo "Не найдена программа: $tool"; exit 1; }
done

C="ip netns exec vpn-client"
S="ip netns exec vpn-server"
N="ip netns exec vpn-net"
TMP=$(mktemp -d)      # ключи и захваты: удаляются при выходе
WEB=""
CAP=""
cleanup() {
    [ -n "$CAP" ] && kill "$CAP" 2>/dev/null || true
    [ -n "$WEB" ] && kill "$WEB" 2>/dev/null || true
    for ns in vpn-client vpn-server vpn-net; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf "$TMP"
}
for ns in vpn-client vpn-server vpn-net; do
    if ip netns list | grep -qw "$ns"; then echo "namespace $ns уже есть, удалите его"; exit 1; fi
done
trap cleanup EXIT
mkdir -p results
exec > >(tee results/lab_output.txt) 2>&1

title() { echo; echo "=== $* ==="; }
start_capture() {      # весь трафик на внешнем канале клиента
    $C tcpdump -U -ni c-s -w "$TMP/cap.pcap" 2>/dev/null &
    CAP=$!
    sleep 1
}
stop_capture() { sleep 1; kill "$CAP"; wait "$CAP" 2>/dev/null || true; CAP=""; }
count() { tcpdump -nr "$TMP/cap.pcap" "$1" 2>/dev/null | wc -l; }
whoami_net() {
    $C python3 -c 'import urllib.request as u
o=u.build_opener(u.ProxyHandler({}))
print("сервер в vpn-net видит адрес:", o.open("http://198.51.100.2:8000", timeout=3).read().decode())'
}

# --- сеть без VPN ---
for ns in vpn-client vpn-server vpn-net; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add c-s netns vpn-client type veth peer name s-c netns vpn-server
ip link add s-n netns vpn-server type veth peer name n-s netns vpn-net
ip -n vpn-client addr add 192.0.2.2/24 dev c-s;    ip -n vpn-client link set c-s up
ip -n vpn-server addr add 192.0.2.1/24 dev s-c;    ip -n vpn-server link set s-c up
ip -n vpn-server addr add 198.51.100.1/24 dev s-n; ip -n vpn-server link set s-n up
ip -n vpn-net addr add 198.51.100.2/24 dev n-s;    ip -n vpn-net link set n-s up
ip -n vpn-client route add default via 192.0.2.1
ip -n vpn-net route add 192.0.2.0/24 via 198.51.100.1
$S sysctl -qw net.ipv4.ip_forward=1
$S iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o s-n -j MASQUERADE
$C sysctl -qw net.ipv6.conf.all.disable_ipv6=1

$N python3 -c '
from http.server import *
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(self.client_address[0].encode())
    def log_message(self, *a): pass
HTTPServer(("198.51.100.2", 8000), H).serve_forever()' &
WEB=$!
sleep 1

title "До VPN: маршруты и внешний адрес"
$C ip route
whoami_net

# --- WireGuard ---
umask 077
for side in client server; do wg genkey | tee "$TMP/$side.key" | wg pubkey > "$TMP/$side.pub"; done

tunnel_up() {
    ip -n vpn-server link add wg0 type wireguard
    $S wg set wg0 listen-port 51820 private-key "$TMP/server.key" \
        peer "$(cat "$TMP/client.pub")" allowed-ips 10.8.0.2/32
    ip -n vpn-server addr add 10.8.0.1/24 dev wg0
    ip -n vpn-server link set wg0 up
    ip -n vpn-client link add wg0 type wireguard
    $C wg set wg0 private-key "$TMP/client.key" peer "$(cat "$TMP/server.pub")" \
        endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
    ip -n vpn-client addr add 10.8.0.2/24 dev wg0
    ip -n vpn-client link set wg0 up
    # full tunnel: маршрут к Endpoint остаётся через c-s (он точнее)
    ip -n vpn-client route replace default dev wg0
}
tunnel_up

title "Связность и счётчики"
$C ping -c 3 10.8.0.1
$C wg show

title "Full tunnel: маршруты и внешний адрес"
$C ip route
whoami_net

title "Шифрование и утечки: захват на внешнем канале"
start_capture
whoami_net
$C ping -c 2 198.51.100.2 >/dev/null
# пробный пакет на порт 53: должен уйти внутри туннеля
$C python3 -c 'import socket; socket.socket(2, 2).sendto(b"dns-leak-test", ("198.51.100.2", 53))'
stop_capture
tcpdump -nr "$TMP/cap.pcap" 2>/dev/null | head -8
echo "пакетов WireGuard (udp 51820): $(count 'udp port 51820')"
echo "открытый HTTP (tcp 8000):      $(count 'tcp port 8000')"
echo "открытый DNS (port 53):        $(count 'port 53')"
echo "пакетов IPv6:                  $(count 'ip6')"

title "MTU: до исправления (MTU туннеля 1500)"
ip -n vpn-client link set wg0 mtu 1500
ip -n vpn-server link set wg0 mtu 1500
for size in 1372 1392 1412 1413 1432 1472; do
    start_capture
    if $C ping -M do -c 1 -W 2 -s $size 10.8.0.1 >/dev/null 2>&1; then r="прошёл"; else r="НЕ прошёл"; fi
    stop_capture
    echo "ping -s $size: $r, IP-фрагментов снаружи: $(count 'ip[6:2] & 0x3fff != 0')"
done

title "MTU: после исправления (MTU туннеля 1420)"
ip -n vpn-client link set wg0 mtu 1420
ip -n vpn-server link set wg0 mtu 1420
for size in 1392 1393 1412; do
    start_capture
    if $C ping -M do -c 1 -W 2 -s $size 10.8.0.1 >/dev/null 2>&1; then r="прошёл"; else r="отклонён сразу (message too long)"; fi
    stop_capture
    echo "ping -s $size: $r, IP-фрагментов снаружи: $(count 'ip[6:2] & 0x3fff != 0')"
done

title "Перезапуск туннеля"
ip -n vpn-client link del wg0
ip -n vpn-server link del wg0
tunnel_up
$C ping -c 2 10.8.0.1

title "Kill switch: туннель оборван"
$C iptables -A OUTPUT -o lo -j ACCEPT
$C iptables -A OUTPUT -o wg0 -j ACCEPT
$C iptables -A OUTPUT -o c-s -p udp -d 192.0.2.1 --dport 51820 -j ACCEPT
$C iptables -P OUTPUT DROP
ip -n vpn-client link del wg0
ip -n vpn-client route replace default via 192.0.2.1
if whoami_net >/dev/null 2>&1; then echo "УТЕЧКА: трафик идёт мимо туннеля"; else echo "трафик заблокирован, утечки нет"; fi
