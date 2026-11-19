# Shared by update.sh and uninstall.sh. The installed templates are the
# ownership reference, including for equivalent drop-ins installed by hand.
isp_unit_text() {
  sed -E \
    -e '/^[[:space:]]*([#;]|$)/d' \
    -e 's/^[[:space:]]+//;s/[[:space:]]+$//' \
    -e 's/^([[:alnum:]]+)[[:space:]]*=[[:space:]]*/\1=/' "$1"
}

isp_unit_matches() {
  local left right
  [[ -f "$1" && -r "$1" && -f "$2" && -r "$2" ]] || return 1
  left=$(isp_unit_text "$1") && right=$(isp_unit_text "$2") && [[ "$left" == "$right" ]]
}

isp_plan_unit_files() {
  local incoming=$1 installed=$2 unit_dir=$3 file service target entry found
  ISP_UNIT_SOURCES=()
  ISP_UNIT_TARGETS=()
  ISP_UNIT_PREVIOUS=()
  for file in vpn-panel-isp@.service caddy-naive.conf mita.conf; do
    [[ -s "$incoming/$file" ]] || die "Missing ISP systemd template: $incoming/$file"
    if [[ "$file" == *.conf ]]; then
      service=${file%.conf}
      target="$unit_dir/$service.service.d/$file"
      found=
      for entry in "$unit_dir/$service.service.d/"*.conf; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        if isp_unit_matches "$entry" "$incoming/$file" || isp_unit_matches "$entry" "$installed/$file"; then
          [[ -z "$found" ]] || die "Duplicate ISP drop-ins: $found and $entry"
          found="$entry"
        elif [[ "$entry" == "$target" ]] || grep -Eq 'vpn-panel-isp@|ispRuntime\.js' "$entry" 2>/dev/null; then
          die "Existing drop-in conflicts with ISP Exit: $entry"
        fi
      done
      target=${found:-$target}
    else
      target="$unit_dir/$file"
      if [[ -e "$target" || -L "$target" ]]; then
        isp_unit_matches "$target" "$incoming/$file" || isp_unit_matches "$target" "$installed/$file" ||
          die "Existing systemd file conflicts with ISP Exit: $target"
      fi
    fi
    ISP_UNIT_SOURCES+=("$incoming/$file")
    ISP_UNIT_TARGETS+=("$target")
    ISP_UNIT_PREVIOUS+=("$installed/$file")
  done
}

isp_install_unit_files() {
  local i source target temp dir
  for i in "${!ISP_UNIT_TARGETS[@]}"; do
    source="${ISP_UNIT_SOURCES[i]}"
    target="${ISP_UNIT_TARGETS[i]}"
    isp_unit_matches "$target" "$source" && continue
    if [[ -e "$target" || -L "$target" ]]; then
      isp_unit_matches "$target" "${ISP_UNIT_PREVIOUS[i]}" ||
        die "Systemd file changed since the ISP preflight: $target"
    fi
    dir=$(dirname -- "$target")
    mkdir -p -- "$dir" || die "Could not create the ISP unit directory: $dir"
    temp=$(mktemp "$dir/.vpn-panel-isp.XXXXXX") || die "Could not stage ISP unit: $target"
    if ! install -m 644 -- "$source" "$temp" || ! mv -fT -- "$temp" "$target"; then
      rm -f -- "$temp"
      die "Could not install ISP unit: $target"
    fi
  done
}
