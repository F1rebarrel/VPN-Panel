#!/usr/bin/env bash
# ==============================================================================
# Panel Naive + Mieru by RIXXX — uninstall.sh  v1.2.6
# Removes all panel components, services, configs, and data.
#
# v1.2.3: Full cleanup for caddy-forwardproxy-naive migration.
# v1.2.6: Cascade/relay cleanup (mieru-client, redsocks, iptables, watchdog).
# ==============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_step()  { echo -e "\n${CYAN}${BOLD}▶ $*${NC}"; }
die()       { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

PANEL_DIR=/opt/panel-naive-mieru
SYSTEMD_UNIT_DIR=/etc/systemd/system
ISP_DEPLOY="$PANEL_DIR/deploy/isp-exit"
ISP_PROFILES=/etc/rixxx-panel/isp-profiles
ISP_RUNTIME=/run/vpn-panel-isp
ISP_TABLE=vpn_panel_isp_mieru

stop_panel_unit() {
  local unit=$1 load state pid enabled
  if ! load=$(systemctl show "$unit" -p LoadState --value) && [[ "$load" != not-found ]]; then
    die "Cannot check the systemd unit: $unit"
  fi
  [[ "$load" != not-found ]] || return 0
  systemctl stop "$unit" || die "Could not stop $unit; firewall and ISP files were left in place"
  state=$(systemctl show "$unit" -p ActiveState --value) || die "Cannot confirm $unit is stopped"
  pid=$(systemctl show "$unit" -p MainPID --value) || die "Cannot confirm $unit has no running process"
  [[ ( "$state" == inactive || "$state" == failed ) && "$pid" == 0 ]] ||
    die "$unit is still running; firewall and ISP files were left in place"
  enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || true
  case "$enabled" in
    enabled*|linked*|alias) systemctl disable "$unit" || die "Could not disable $unit" ;;
  esac
}

remove_isp_files() {
  local installed="$ISP_DEPLOY" checkout file service entry
  checkout=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/panel/deploy/isp-exit
  if [[ -r "$installed/unit-files.sh" ]]; then
    source "$installed/unit-files.sh"
  elif [[ -r "$checkout/unit-files.sh" ]]; then
    source "$checkout/unit-files.sh"
  fi
  for file in vpn-panel-isp@.service caddy-naive.conf mita.conf; do
    if [[ "$file" == *.conf ]]; then
      service=${file%.conf}
      set -- "$SYSTEMD_UNIT_DIR/$service.service.d/"*.conf
    else
      set -- "$SYSTEMD_UNIT_DIR/$file"
    fi
    for entry in "$@"; do
      [[ -e "$entry" || -L "$entry" ]] || continue
      # cmp also works on installations predating the shared helper.
      if cmp -s -- "$entry" "$installed/$file" || cmp -s -- "$entry" "$checkout/$file" ||
         { declare -F isp_unit_matches >/dev/null &&
           { isp_unit_matches "$entry" "$installed/$file" || isp_unit_matches "$entry" "$checkout/$file"; }; }; then
        rm -f -- "$entry" || die "Could not remove ISP unit file: $entry"
      elif [[ "$entry" == */"$file" ]] || grep -Eq 'vpn-panel-isp@|ispRuntime\.js' "$entry" 2>/dev/null; then
        log_warn "Kept an unrecognized ISP-related systemd file: $entry"
      fi
    done
    [[ "$file" != *.conf ]] || rmdir "$SYSTEMD_UNIT_DIR/$service.service.d" 2>/dev/null || true
  done
  rm -rf -- "$ISP_PROFILES" "$ISP_RUNTIME"
}

remove_isp_filter() {
  local tables
  if command -v nft >/dev/null; then
    tables=$(nft list tables) || die "Cannot inspect nftables; ISP files were left in place"
    if grep -Fxq "table inet $ISP_TABLE" <<< "$tables"; then
      if ! nft delete table inet "$ISP_TABLE"; then
        tables=$(nft list tables) || die "Could not confirm removal of inet $ISP_TABLE"
        if grep -Fxq "table inet $ISP_TABLE" <<< "$tables"; then
          die "Could not remove inet $ISP_TABLE; ISP files were left in place"
        fi
      fi
    fi
  elif [[ -e "$ISP_PROFILES" || -e "$ISP_RUNTIME" || -e "$SYSTEMD_UNIT_DIR/vpn-panel-isp@.service" ]]; then
    die "nft is required to verify removal of inet $ISP_TABLE; ISP files were left in place"
  fi
}

[[ $EUID -ne 0 ]] && die "Run as root (sudo bash uninstall.sh)"

echo -e "\n${RED}${BOLD}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${RED}${BOLD}║   Panel Naive + Mieru — UNINSTALL  v1.2.6                ║${NC}"
echo -e "${RED}${BOLD}╚══════════════════════════════════════════════════════════╝${NC}\n"

echo -e "${YELLOW}${BOLD}WARNING:${NC} This will permanently remove ALL panel data, users,"
echo -e "         configurations, binaries, and log files."
echo ""
read -rp "Type 'yes' to confirm uninstall: " CONFIRM
[[ "$CONFIRM" != "yes" ]] && { log_info "Aborted."; exit 0; }

# ── Stop and disable services ─────────────────────────────────────────────────
log_step "Stopping and disabling services"

if command -v pm2 >/dev/null; then
  pm2 delete panel-naive-mieru 2>/dev/null || true
  panel_pids=$(pm2 pid panel-naive-mieru 2>/dev/null) || die "Cannot confirm the panel process is stopped"
  if grep -Eq '^[[:space:]]*[1-9][0-9]*[[:space:]]*$' <<< "$panel_pids"; then
    die "The web panel is still running; firewall and ISP files were left in place"
  fi
  pm2 save --force >/dev/null 2>&1 || die "Could not save the PM2 process list"
fi
log_info "PM2 panel process removed ✓"

stop_panel_unit caddy-naive.service
stop_panel_unit mita.service
stop_panel_unit vpn-panel-isp@naive.service
stop_panel_unit vpn-panel-isp@mieru.service

log_step "Removing ISP Exit"
remove_isp_filter
remove_isp_files
systemctl daemon-reload || die "Could not reload systemd after ISP cleanup"

# Legacy v1.2.x: naive.service
if systemctl is-active naive &>/dev/null 2>&1 || \
   systemctl is-enabled naive &>/dev/null 2>&1; then
  systemctl stop    naive 2>/dev/null || true
  systemctl disable naive 2>/dev/null || true
  log_info "naive.service (legacy) stopped and disabled ✓"
fi

# ── Existing cascade relay cleanup (only if this installation owns it) ───────
RELAY_OWNED=false
RELAY_SHARED=false
if grep -Fq '/var/lib/rixxx-panel/mieru-client-config.json' /etc/systemd/system/mieru.service 2>/dev/null ||
   [[ -f /var/lib/rixxx-panel/mieru-client-config.json ]]; then
  RELAY_OWNED=true
  log_step "Removing panel cascade (relay) artifacts"
  # 1) iptables REDSOCKS chain + OUTPUT owner-match jump (mita uid).
  MITA_UID="$(id -u mita 2>/dev/null || true)"
  if [[ -n "$MITA_UID" ]]; then
    while iptables -t nat -C OUTPUT -p tcp -m owner --uid-owner "$MITA_UID" -j REDSOCKS 2>/dev/null; do
      iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner "$MITA_UID" -j REDSOCKS 2>/dev/null || break
    done
  fi
  if rules=$(iptables -t nat -S 2>/dev/null); then
    if grep -Eq ' -(j|g) REDSOCKS([[:space:]]|$)' <<< "$rules"; then
      RELAY_SHARED=true
      log_warn "Kept the REDSOCKS chain and service because other firewall rules still reference them"
    else
      iptables -t nat -F REDSOCKS 2>/dev/null || true
      iptables -t nat -X REDSOCKS 2>/dev/null || true
    fi
  else
    RELAY_SHARED=true
    log_warn "Could not verify iptables REDSOCKS ownership; the chain and service were kept"
  fi
  command -v netfilter-persistent &>/dev/null && netfilter-persistent save 2>/dev/null || true

  # 2) mieru-client relay service.
  systemctl stop    mieru 2>/dev/null || true
  systemctl disable mieru 2>/dev/null || true
  rm -f /etc/systemd/system/mieru.service

  # 3) redsocks service + drop-in.
  if ! $RELAY_SHARED; then
    systemctl stop    redsocks 2>/dev/null || true
    systemctl disable redsocks 2>/dev/null || true
    rm -f /etc/redsocks.conf
  fi
  rm -f /etc/systemd/system/redsocks.service.d/cascade.conf
  rmdir /etc/systemd/system/redsocks.service.d 2>/dev/null || true

  # 4) Watchdog + cron.
  rm -f /usr/local/bin/mieru-watchdog.sh
  rm -f /etc/cron.d/mieru-cascade-watchdog

  # 5) Cascade state + client config (contains exit credentials → shred).
  [[ -f /var/lib/rixxx-panel/mieru-client-config.json ]] && \
    { shred -u /var/lib/rixxx-panel/mieru-client-config.json 2>/dev/null || \
      rm -f /var/lib/rixxx-panel/mieru-client-config.json; }
  rm -f /var/lib/rixxx-panel/cascade-mieru.state
  log_info "Panel cascade artifacts cleaned up"
fi

# ── Remove systemd unit files ─────────────────────────────────────────────────
log_step "Removing systemd unit files"
rm -f /etc/systemd/system/caddy-naive.service   # v1.2.3
rm -f /etc/systemd/system/naive.service         # v1.2.x legacy
# Remove only known installer-generated fallback units; leave package/admin units.
if [[ -f "$SYSTEMD_UNIT_DIR/mita.service" && ! -L "$SYSTEMD_UNIT_DIR/mita.service" ]]; then
  hash=$(sha256sum "$SYSTEMD_UNIT_DIR/mita.service") || die "Cannot identify the local mita.service"
  case "${hash%% *}" in
    e7eb064e814bc0fd758628b62a86fcade82fa605c39fd3c58b76acc8f2b3e65f|\
    058870c0130b48785d218bd554ab6ec273497b18133a5af4cce47ee6e74a87a9)
      rm -f -- "$SYSTEMD_UNIT_DIR/mita.service" ;;
  esac
fi
systemctl daemon-reload
log_info "Systemd units removed ✓"

# ── Remove binaries ───────────────────────────────────────────────────────────
log_step "Removing binaries"
# v1.2.3: caddy-forwardproxy-naive binary
if [[ -f /usr/local/bin/caddy-naive ]]; then
  rm -f /usr/local/bin/caddy-naive
  log_info "/usr/local/bin/caddy-naive removed ✓"
fi
# v1.2.x legacy: standalone naive binary
if [[ -f /usr/local/bin/naive ]]; then
  rm -f /usr/local/bin/naive
  log_info "/usr/local/bin/naive (legacy) removed ✓"
fi
log_info "Binaries removed ✓"

# ── Remove configuration directories ─────────────────────────────────────────
log_step "Removing configuration directories"
# v1.2.3: Caddy config dir (Caddyfile, probe_secret, version)
if [[ -d /etc/caddy-naive ]]; then
  rm -rf /etc/caddy-naive
  log_info "/etc/caddy-naive removed ✓"
fi
# v1.2.x legacy: naive config dir (config.json, htpasswd)
if [[ -d /etc/naive ]]; then
  rm -rf /etc/naive
  log_info "/etc/naive (legacy) removed ✓"
fi
# Panel config
rm -rf /etc/rixxx-panel
log_info "/etc/rixxx-panel removed ✓"
log_info "Configuration directories removed ✓"

# ── Remove fake site ──────────────────────────────────────────────────────────
log_step "Removing fake site"
if [[ -d /var/www/fake-site ]]; then
  rm -rf /var/www/fake-site
  log_info "/var/www/fake-site removed ✓"
else
  log_info "Fake site directory not found (skipped)"
fi
rm -rf /var/www/panel-stub

# ── Remove panel directory ────────────────────────────────────────────────────
log_step "Removing panel files"
if [[ -d /opt/panel-naive-mieru ]]; then
  rm -rf /opt/panel-naive-mieru
  log_info "/opt/panel-naive-mieru removed ✓"
fi
log_info "Panel files removed ✓"

# ── Remove database and runtime data ─────────────────────────────────────────
log_step "Removing database and runtime data"
if [[ -f /var/lib/rixxx-panel/db.sqlite ]]; then
  shred -u /var/lib/rixxx-panel/db.sqlite 2>/dev/null || \
    rm -f /var/lib/rixxx-panel/db.sqlite
  log_info "SQLite database securely removed ✓"
fi
rm -rf /var/lib/rixxx-panel
log_info "Runtime data removed ✓"

# ── Remove logs ───────────────────────────────────────────────────────────────
log_step "Removing logs"
rm -rf /var/log/caddy-naive                    # v1.2.3 caddy access logs
rm -rf /var/log/naive                          # v1.2.x legacy naive logs
rm -f  /var/log/panel-naive-mieru.log          # PM2 panel log
rm -f  /var/log/rixxx-panel-install.log        # install log
log_info "Logs removed ✓"

# ── Remove Certbot renewal hook (v1.2.x legacy) ───────────────────────────────
if [[ -f /etc/letsencrypt/renewal-hooks/deploy/restart-naive.sh ]]; then
  rm -f /etc/letsencrypt/renewal-hooks/deploy/restart-naive.sh
  log_info "Certbot renewal hook removed ✓"
fi

# ── Remove sysctl tuning ──────────────────────────────────────────────────────
if [[ -f /etc/sysctl.d/99-rixxx-panel.conf ]]; then
  rm -f /etc/sysctl.d/99-rixxx-panel.conf
  sysctl -p /etc/sysctl.conf 2>/dev/null || true
  log_info "Sysctl tuning removed ✓"
fi

# ── UFW cleanup (optional) ────────────────────────────────────────────────────
echo ""
read -rp "Remove UFW rules added by the panel? [y/N]: " UFW_CLEAN
if [[ "${UFW_CLEAN^^}" == "Y" ]]; then
  log_step "Cleaning UFW rules"
  ufw_rules=$(LC_ALL=C ufw status numbered) || die "Cannot inspect UFW rules"
  # Delete by rule number from the end. Restrict deletion to the panel's tags.
  while IFS= read -r number; do
    [[ -n "$number" ]] || continue
    ufw --force delete "$number" || die "Cannot delete tagged UFW rule $number"
  done < <(awk '
    $0 ~ /# (CaddyNaive HTTPS|NaiveProxy HTTPS|Mieru TCP|Mieru UDP|Panel Web UI|Certbot HTTP-01|ACME HTTP-01 \+ redir HTTPS)$/ {
      if (match($0, /^\[[[:space:]]*[0-9]+\]/)) {
        number = substr($0, 1, RLENGTH);
        gsub(/[^0-9]/, "", number);
        print number;
      }
    }' <<< "$ufw_rules" | sort -rn)
  log_info "UFW rules cleaned ✓"
fi

# ── Optional: remove mita package ────────────────────────────────────────────
echo ""
read -rp "Also remove the mita (Mieru) package via apt? [y/N]: " REMOVE_MITA
if [[ "${REMOVE_MITA^^}" == "Y" ]]; then
  log_step "Removing mita package"
  apt-get -o APT::Get::AutomaticRemove=false remove -y mita || die "Could not remove the Mita package"
  log_info "mita package removed ✓"
fi

# ── Optional: remove redsocks package (lazy-installed for cascade Variant B) ──
if $RELAY_OWNED && ! $RELAY_SHARED && dpkg -l redsocks 2>/dev/null | grep -q '^ii'; then
  echo ""
  read -rp "Also remove the redsocks package (used by cascade relay)? [y/N]: " REMOVE_REDSOCKS
  if [[ "${REMOVE_REDSOCKS^^}" == "Y" ]]; then
    log_step "Removing redsocks package"
    apt-get -o APT::Get::AutomaticRemove=false remove -y redsocks || die "Could not remove the redsocks package"
    log_info "redsocks package removed ✓"
  fi
fi

# ── Final summary ─────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}${BOLD}║   Uninstall complete ✓                                    ║${NC}"
echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Removed:${NC}"
echo -e "    • caddy-naive binary + service + Caddyfile"
echo -e "    • Legacy naive binary + service (v1.2.x)"
echo -e "    • Panel files (/opt/panel-naive-mieru)"
echo -e "    • Configuration (/etc/rixxx-panel, /etc/caddy-naive)"
echo -e "    • Panel-owned ISP services, profiles, runtime files and Mieru nftables table"
echo -e "    • Fake site (/var/www/fake-site)"
echo -e "    • Database (/var/lib/rixxx-panel/db.sqlite)"
if $RELAY_OWNED; then echo -e "    • Panel-owned cascade relay files and rules"; fi
echo -e "    • Logs (/var/log/caddy-naive, /var/log/panel-naive-mieru.log)"
echo ""
echo -e "  ${BOLD}Still installed:${NC}"
[[ "${REMOVE_MITA^^}" != "Y" ]] && \
  echo -e "    • Mieru (mita) — remove with: ${CYAN}apt remove mita${NC}"
echo -e "    • Node.js and PM2 — remove with: ${CYAN}npm uninstall -g pm2 && apt remove nodejs${NC}"
echo -e "    • nftables and other firewall tables"
echo -e "    • Shared certificates in /var/lib/caddy and /etc/letsencrypt (if any)"
echo ""
