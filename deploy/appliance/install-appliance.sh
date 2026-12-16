#!/usr/bin/env bash
# Open Lantern — Turnkey Linux / Raspberry Pi Captive-Portal Appliance Installer (D7)
#
# Idempotent root setup script for Raspberry Pi OS Lite (Trixie or Bookworm), Debian, or Ubuntu.
# Configures:
#   - Unprivileged `lantern` system user (`dialout` group, CAP_NET_BIND_SERVICE on :80)
#   - `hostapd` open 2.4 GHz shelter AP (`ap_isolate=1`, SSID default `Lantern`)
#   - `dnsmasq` offline DHCP (`10.0.0.10-250`) + wildcard captive DNS (`address=/#/10.0.0.1`)
#   - Stable USB radio `udev` rules (`/dev/ttyLANTERN_RADIO`)
#   - Encrypted `LNVT1` vault + printable `/var/lib/lantern/KIT-CARD.txt` with Desk PIN
#
# Usage:
#   sudo ./install-appliance.sh --hall-name "Pine Ridge" [--meshcore-port /dev/ttyLANTERN_RADIO]
#                               [--meshtastic-port /dev/ttyUSB0] [--iface wlan0] [--ssid Lantern]
#                               [--pi-minimal-wifi] [--no-apt]

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

HALL_NAME="Pine Ridge"
CHANNEL=""
SSID="Lantern"
IFACE="wlan0"
MESHCORE_PORT=""
MESHTASTIC_PORT=""
BINARY_PATH=""
PI_MINIMAL_WIFI=0
NO_APT=0

usage() {
  cat <<'EOF'
Open Lantern Captive-Portal Appliance Installer

Options:
  --hall-name <NAME>        Human-readable hall name (default: "Pine Ridge")
  --channel <SLUG>          Channel slug (default: derived from --hall-name)
  --ssid <SSID>             Wi-Fi hotspot name (default: "Lantern")
  --iface <IFACE>           Wi-Fi AP interface (default: "wlan0")
  --meshcore-port <PATH>    Attach stock MeshCore USB radio (e.g. /dev/ttyLANTERN_RADIO)
  --meshtastic-port <PATH>  Attach stock Meshtastic USB radio (e.g. /dev/ttyUSB0)
  --binary <PATH>           Path to prebuilt `lantern` binary (auto-detected if omitted)
  --pi-minimal-wifi         Switch Raspberry Pi brcmfmac to minimal Wi-Fi firmware (~20 clients)
  --no-apt                  Skip apt-get install (for offline installs with packages preinstalled)
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hall-name) HALL_NAME="${2:?missing value for --hall-name}"; shift 2 ;;
    --channel) CHANNEL="${2:?missing value for --channel}"; shift 2 ;;
    --ssid) SSID="${2:?missing value for --ssid}"; shift 2 ;;
    --iface) IFACE="${2:?missing value for --iface}"; shift 2 ;;
    --meshcore-port) MESHCORE_PORT="${2:?missing value for --meshcore-port}"; shift 2 ;;
    --meshtastic-port) MESHTASTIC_PORT="${2:?missing value for --meshtastic-port}"; shift 2 ;;
    --binary) BINARY_PATH="${2:?missing value for --binary}"; shift 2 ;;
    --pi-minimal-wifi) PI_MINIMAL_WIFI=1; shift ;;
    --no-apt) NO_APT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run this installer as root (e.g. sudo $0 --hall-name \"Pine Ridge\")." >&2
  exit 1
fi

# Wi-Fi allows 1-32 bytes; a line break would also add lines to hostapd.conf and lantern.env.
if [[ -z "${SSID}" || "$(printf '%s' "${SSID}" | wc -c)" -gt 32 || "${SSID}" == *[[:cntrl:]]* ]]; then
  echo "Error: --ssid must be 1 to 32 bytes on one line (accents and emoji use more than one byte)." >&2
  exit 1
fi

if [[ -z "${CHANNEL}" ]]; then
  CHANNEL="$(printf '%s' "${HALL_NAME}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9_-]+/-/g; s/^-+//; s/-+$//')"
  CHANNEL="${CHANNEL:-emergency}"
fi

# Locate prebuilt `lantern` binary (release tarball root, script dir, or PATH).
if [[ -z "${BINARY_PATH}" ]]; then
  for candidate in \
    "${SCRIPT_DIR}/../lantern" \
    "${SCRIPT_DIR}/lantern" \
    "${SCRIPT_DIR}/../../target/release/lantern" \
    "$(command -v lantern 2>/dev/null || true)"; do
    if [[ -n "${candidate}" && -x "${candidate}" ]]; then
      BINARY_PATH="${candidate}"
      break
    fi
  done
fi

if [[ -z "${BINARY_PATH}" || ! -x "${BINARY_PATH}" ]]; then
  echo "Error: could not find executable 'lantern' binary. Pass --binary /path/to/lantern." >&2
  exit 1
fi

# An existing vault only opens under the channel it was created with, so check that before
# changing anything. Without --init this is a read-only command; its output is a secret invite.
VAULT=/var/lib/lantern/lantern.enc
if [[ -f "${VAULT}" ]]; then
  if ! VAULT_ERROR="$("${BINARY_PATH}" --vault "${VAULT}" --channel "${CHANNEL}" --export-peer-invite 2>&1 >/dev/null)"; then
    echo "Error: this device already has a hall that does not open as '${HALL_NAME}' (channel '${CHANNEL}')." >&2
    printf '%s\n' "${VAULT_ERROR}" | sed 's/^/    /' >&2
    echo "Nothing was changed. Re-run with the --hall-name (and --channel) used the first time." >&2
    exit 1
  fi
fi

echo "==> Installing Open Lantern appliance for '${HALL_NAME}' (channel='${CHANNEL}', ssid='${SSID}', iface='${IFACE}')"

if [[ "${NO_APT}" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq hostapd dnsmasq iw rfkill
fi

# 1. Create unprivileged system user and data directories.
if ! id -u lantern >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/lantern --shell /usr/sbin/nologin --groups dialout lantern
else
  usermod -a -G dialout lantern || true
fi

install -d -m 0750 -o lantern -g lantern /var/lib/lantern
install -d -m 0755 -o lantern -g lantern /var/lib/lantern/files
install -d -m 0755 /etc/lantern
install -m 0755 "${BINARY_PATH}" /usr/local/bin/lantern

# 2. Install udev rules for stable USB radio naming.
install -m 0644 "${SCRIPT_DIR}/99-lantern-radio.rules" /etc/udev/rules.d/99-lantern-radio.rules
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules || true
  udevadm trigger --subsystem-match=tty || true
fi

# 3. Optional Raspberry Pi minimal Wi-Fi firmware (~20 concurrent phones).
# Pi OS ships it as a Debian alternative (BCM43455: Pi 3B+, 4B, 5).
if [[ "${PI_MINIMAL_WIFI}" -eq 1 ]]; then
  FW_ALT="cyfmac43455-sdio.bin"
  FW_MINIMAL="$(update-alternatives --list "${FW_ALT}" 2>/dev/null | grep -- '-minimal\.bin$' || true)"
  if [[ -z "${FW_MINIMAL}" ]]; then
    echo "Error: --pi-minimal-wifi: no minimal firmware alternative for ${FW_ALT} on this system." >&2
    echo "       Re-run without --pi-minimal-wifi to keep the standard firmware." >&2
    exit 1
  fi
  update-alternatives --set "${FW_ALT}" "${FW_MINIMAL}"
  echo "    Minimal Wi-Fi firmware selected (takes effect on reboot)"
fi

# 4. Configure static 10.0.0.1/24 AP interface and keep NetworkManager off it.
# The networkd file only matters where systemd-networkd runs; Pi OS uses NetworkManager,
# so the hostapd drop-in in step 5 is what restores the address on every boot.
if [[ -d /etc/NetworkManager/conf.d ]]; then
  cat > /etc/NetworkManager/conf.d/99-lantern-unmanaged.conf <<EOF
[keyfile]
unmanaged-devices=interface-name:${IFACE}
EOF
  systemctl reload NetworkManager 2>/dev/null || true
fi

if [[ -d /etc/systemd/network ]]; then
  cat > "/etc/systemd/network/10-lantern-${IFACE}.network" <<EOF
[Match]
Name=${IFACE}

[Network]
Address=10.0.0.1/24
ConfigureWithoutCarrier=yes
EOF
fi

# Pi OS ships with Wi-Fi off, and NetworkManager re-applies its saved radio state at every
# boot (even for unmanaged devices), so a one-off `rfkill unblock` does not survive a reboot.
if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager; then
  nmcli radio wifi on
fi
if command -v rfkill >/dev/null 2>&1; then
  rfkill unblock wifi || true
fi
ip link set "${IFACE}" up 2>/dev/null || true
ip addr replace 10.0.0.1/24 dev "${IFACE}" 2>/dev/null || true

# 5. Install hostapd (ap_isolate=1) and dnsmasq (wildcard captive DNS).
install -d -m 0755 /etc/hostapd /etc/dnsmasq.d
SSID_SED="$(printf '%s' "${SSID}" | sed 's/[&|\\]/\\&/g')"
sed \
  -e "s|^interface=.*|interface=${IFACE}|" \
  -e "s|^ssid=.*|ssid=${SSID_SED}|" \
  "${SCRIPT_DIR}/hostapd-lantern.conf" > /etc/hostapd/hostapd-lantern.conf
chmod 0644 /etc/hostapd/hostapd-lantern.conf

# Debian's hostapd.service is skipped (without an error) unless /etc/hostapd/hostapd.conf
# exists, so point both its condition and its command line at our config instead.
install -d -m 0755 /etc/systemd/system/hostapd.service.d /etc/systemd/system/dnsmasq.service.d
cat > /etc/systemd/system/hostapd.service.d/lantern.conf <<EOF
[Unit]
ConditionFileNotEmpty=
ConditionFileNotEmpty=/etc/hostapd/hostapd-lantern.conf
StartLimitIntervalSec=0

[Service]
ExecStartPre=-/usr/sbin/rfkill unblock wifi
ExecStart=
ExecStart=/usr/sbin/hostapd -B -P /run/hostapd.pid /etc/hostapd/hostapd-lantern.conf
ExecStartPost=/usr/sbin/ip addr replace 10.0.0.1/24 dev ${IFACE}
Restart=on-failure
RestartSec=2
EOF

# dnsmasq binds 10.0.0.1, so it must start after hostapd has assigned it, and retry until then.
cat > /etc/systemd/system/dnsmasq.service.d/lantern.conf <<'EOF'
[Unit]
Wants=hostapd.service
After=hostapd.service
StartLimitIntervalSec=0

[Service]
Restart=on-failure
RestartSec=2
EOF

sed \
  -e "s|^interface=.*|interface=${IFACE}|" \
  "${SCRIPT_DIR}/dnsmasq-lantern.conf" > /etc/dnsmasq.d/lantern.conf
chmod 0644 /etc/dnsmasq.d/lantern.conf

# 6. Initialize encrypted vault & Desk PIN once (idempotent on re-run).
if [[ ! -f "${VAULT}" ]]; then
  # runuser without a shell: names such as "St. John's Hall" must not be parsed as shell code.
  runuser -u lantern -- /usr/local/bin/lantern --init --vault "${VAULT}" \
    --channel="${CHANNEL}" --hall-name="${HALL_NAME}" --export-peer-invite \
    > /var/lib/lantern/init-invite.txt
  chmod 0600 /var/lib/lantern/init-invite.txt
  chown lantern:lantern /var/lib/lantern/init-invite.txt
fi

# 7. Write /etc/lantern/lantern.env and install hardened systemd unit.
# systemd splits LANTERN_EXTRA_ARGS at spaces, so the SSID has its own quoted variable.
EXTRA_ARGS=""
if [[ -n "${MESHCORE_PORT}" ]]; then
  EXTRA_ARGS="${EXTRA_ARGS} --meshcore-port ${MESHCORE_PORT}"
fi
if [[ -n "${MESHTASTIC_PORT}" ]]; then
  EXTRA_ARGS="${EXTRA_ARGS} --meshtastic-port ${MESHTASTIC_PORT}"
fi

SSID_ENV="$(printf '%s' "${SSID}" | sed 's/["\\$`]/\\&/g')"
cat > /etc/lantern/lantern.env <<EOF
LANTERN_CHANNEL=${CHANNEL}
LANTERN_WIFI_SSID="${SSID_ENV}"
LANTERN_EXTRA_ARGS=${EXTRA_ARGS}
EOF
chmod 0644 /etc/lantern/lantern.env

install -m 0644 "${SCRIPT_DIR}/lantern.service" /etc/systemd/system/lantern.service

# 8. Write printable KIT-CARD.txt (0600) with Desk PIN and volunteer quickstart.
DESK_PIN="(see /var/lib/lantern/lantern.enc.desk)"
if [[ -f /var/lib/lantern/lantern.enc.desk ]]; then
  DESK_PIN="$(tr -d '[:space:]' < /var/lib/lantern/lantern.enc.desk)"
fi

# Create it 0600 from the first byte (umask + fresh file), not chmod after the PIN is on disk.
rm -f /var/lib/lantern/KIT-CARD.txt
( umask 077
cat > /var/lib/lantern/KIT-CARD.txt <<EOF
================================================================
  OPEN LANTERN — SHELTER KIT CARD
================================================================
  Hall Name : ${HALL_NAME}
  Channel   : ${CHANNEL}
  Wi-Fi     : ${SSID} (open offline network, no password)
  Board URL : http://10.0.0.1  (or http://lantern.local)
  Desk Sign : http://10.0.0.1/desk
  Desk PIN  : ${DESK_PIN}
================================================================

VOLUNTEER QUICKSTART:
1. Plug in power (and optional USB MeshCore or Meshtastic radio).
2. Connect any phone to Wi-Fi "${SSID}" — the Lantern board pops
   up automatically (or open http://10.0.0.1).
3. Tap "Desk PIN" (top-right) and enter the Desk PIN above to post
   Official Notices, confirm emergencies, assign teams, or tap
   [ Link & Sync ] to pair with nearby halls.
4. Drop PDFs, maps, or .apk/.uf2 files into /var/lib/lantern/files
   and restart lantern to publish verified downloads automatically.
5. Keep this card at the volunteer desk — do NOT share the Desk PIN
   with the public Wi-Fi board.
================================================================
EOF
)
chmod 0600 /var/lib/lantern/KIT-CARD.txt
chown lantern:lantern /var/lib/lantern/KIT-CARD.txt

# 9. Enable and start services.
systemctl daemon-reload
systemctl unmask hostapd 2>/dev/null || true
systemctl enable hostapd dnsmasq lantern.service
# A failed first start is retried by systemd, so judge the result by the check below.
systemctl restart hostapd || true
systemctl restart dnsmasq || true
systemctl restart lantern.service || true

# 10. Confirm the appliance is really up: a skipped or crash-looping unit must not look installed.
# A crash-looping unit is briefly "active" on every restart, so the board must also answer and
# every service must keep the same process for several checks in a row.
board_answers() {
  local status_line
  # shellcheck disable=SC2016 # expanded by the inner shell
  status_line="$(timeout 3 bash -c '
    exec 3<>/dev/tcp/10.0.0.1/80
    printf "GET / HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n" >&3
    IFS= read -r line <&3
    printf "%s" "$line"' 2>/dev/null)" || return 1
  [[ "${status_line}" == "HTTP/1.1 200 "* ]]
}
service_pids() {
  systemctl show -p MainPID --value hostapd dnsmasq lantern.service
}
appliance_ready() {
  systemctl is-active --quiet hostapd \
    && systemctl is-active --quiet dnsmasq \
    && systemctl is-active --quiet lantern.service \
    && ip -4 -o addr show dev "${IFACE}" | grep -q ' 10\.0\.0\.1/24 ' \
    && board_answers
}
READY=0
STABLE=0
LAST_PIDS=""
for _ in $(seq 1 30); do
  sleep 1
  PIDS="$(service_pids)"
  if appliance_ready && [[ "${PIDS}" == "${LAST_PIDS}" ]]; then
    STABLE=$((STABLE + 1))
  else
    STABLE=0
  fi
  LAST_PIDS="${PIDS}"
  if [[ "${STABLE}" -ge 5 ]]; then READY=1; break; fi
done
if [[ "${READY}" -ne 1 ]]; then
  echo "" >&2
  echo "Error: the files are installed, but the hotspot or hub is not running:" >&2
  for unit in hostapd dnsmasq lantern; do
    echo "    ${unit}: $(systemctl is-active "${unit}" || true)" >&2
  done
  ip -br addr show dev "${IFACE}" >&2 || true
  echo "Last lantern log lines:" >&2
  journalctl -b -u lantern -n 5 --no-pager -o cat >&2 || true
  echo "Inspect with: journalctl -b -u hostapd -u dnsmasq -u lantern" >&2
  exit 1
fi

echo ""
echo "==> Open Lantern appliance installed!"
echo "    Board URL : http://10.0.0.1  (Wi-Fi SSID: ${SSID})"
echo "    Kit Card  : /var/lib/lantern/KIT-CARD.txt (chmod 0600 — print for the volunteer desk)"
