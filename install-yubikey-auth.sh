#!/bin/bash

# Accept a YubiKey touch in place of the password for pkexec and sudo on this machine.
#   install-yubikey-auth.sh              install pam-u2f, register the plugged-in key, enable it
#   install-yubikey-auth.sh --add-key    register another key, such as a backup, for the same user
#   install-yubikey-auth.sh --uninstall  take the key back out of pkexec and sudo
# Run it as your user. It relaunches itself through pkexec for root.

set -euo pipefail

# Overridable only so tests can point the edits at scratch copies.
pam_dir=${PAM_DIR:-/etc/pam.d}
vendor_pam_dir=${VENDOR_PAM_DIR:-/usr/lib/pam.d}
mappings=${U2F_MAPPINGS:-/etc/u2f_mappings}
sudo_cache=${SUDO_CACHE_FILE:-/etc/sudoers.d/10-timestamp}

origin=pam://$(uname -n)
pam_line="auth       sufficient   pam_u2f.so cue nouserok authfile=$mappings origin=$origin appid=$origin"
pam_files=(polkit-1 sudo)

usage() {
  echo "Usage: install-yubikey-auth.sh [--add-key | --uninstall]" >&2
}

# The user who ran the script, not root.
target_user() {
  local uid=${PKEXEC_UID:-${SUDO_UID:-}}
  if [[ -z $uid || $uid == 0 ]]; then
    echo "Run this as your own user. It elevates through pkexec." >&2
    return 1
  fi
  id -nu "$uid"
}

# Write stdin to a path through a temp file beside it, setting the mode before the rename.
write_file() {
  local path=$1 mode=$2 tmp
  tmp=$(mktemp "$path.XXXXXX")
  cat >"$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
}

install_module() {
  pacman -S --needed --noconfirm pam-u2f
  if [[ ! -f /usr/lib/security/pam_u2f.so ]]; then
    echo "pam_u2f.so is missing after installing pam-u2f" >&2
    return 1
  fi
}

# A user's mapping is one line: user:credential[:credential...]
register_key() {
  local user=$1 mode=${2:-first} existing credential
  existing=$(awk -v prefix="$user:" 'index($0, prefix) == 1' "$mappings" 2>/dev/null || true)

  if [[ $mode == first && -n $existing ]]; then
    echo "$user already has a key in $mappings. Use --add-key for another."
    return 0
  fi
  if [[ $mode == add && -z $existing ]]; then
    echo "$user has no key yet. Run without --add-key first." >&2
    return 1
  fi

  echo "Touch the YubiKey when it blinks."
  if [[ $mode == add ]]; then
    credential=$(pamu2fcfg -n -o "$origin" -i "$origin")
    {
      awk -v prefix="$user:" 'index($0, prefix) != 1' "$mappings"
      echo "$existing$credential"
    } | write_file "$mappings" 0644
  else
    credential=$(pamu2fcfg -u "$user" -o "$origin" -i "$origin")
    {
      cat "$mappings" 2>/dev/null || true
      echo "$credential"
    } | write_file "$mappings" 0644
  fi
  echo "Registered the key for $user in $mappings"
}

# Put the pam_u2f line above the first auth line. /etc/pam.d/polkit-1 does not exist until
# now; it starts as a copy of the packaged file, which it then overrides.
enable_pam() {
  local name=$1 file=$pam_dir/$1
  if [[ ! -f $file ]]; then
    cp "$vendor_pam_dir/$name" "$file"
  fi
  if grep -q pam_u2f.so "$file"; then
    echo "$file already accepts the key"
    return 0
  fi
  awk -v line="$pam_line" '!done && /^auth/ { print line; done = 1 } { print }' "$file" |
    write_file "$file" 0644
  if ! grep -q pam_u2f.so "$file"; then
    echo "$file has no auth line to put the key above" >&2
    return 1
  fi
  echo "Updated $file"
}

disable_pam() {
  local name=$1 file=$pam_dir/$1
  [[ -f $file ]] || return 0
  awk '!/pam_u2f\.so/' "$file" | write_file "$file" 0644
  if [[ -f $vendor_pam_dir/$name ]] && cmp -s "$file" "$vendor_pam_dir/$name"; then
    rm "$file"
    echo "Removed $file, so the packaged $vendor_pam_dir/$name applies again"
  else
    echo "Updated $file"
  fi
}

# One sudo authentication covers every terminal, and shells without one, for 15 minutes.
enable_sudo_cache() {
  local tmp
  tmp=$(mktemp)
  printf 'Defaults timestamp_type=global\nDefaults timestamp_timeout=15\n' >"$tmp"
  visudo -cqf "$tmp"
  install -m 0440 "$tmp" "$sudo_cache"
  rm -f "$tmp"
  echo "Installed $sudo_cache"
}

main() {
  local user name
  case ${1:-} in
    '')
      user=$(target_user)
      install_module
      register_key "$user"
      for name in "${pam_files[@]}"; do
        enable_pam "$name"
      done
      enable_sudo_cache
      cat <<EOF

Done. The password still works whenever the key is unplugged. To test, in a terminal:
  sudo -k; sudo -v    touch the key
  pkexec true         touch the key
EOF
      ;;
    --add-key)
      user=$(target_user)
      register_key "$user" add
      ;;
    --uninstall)
      for name in "${pam_files[@]}"; do
        disable_pam "$name"
      done
      rm -f "$sudo_cache"
      echo "Removed $sudo_cache. Left $mappings and the pam-u2f package in place."
      ;;
    *)
      usage
      return 2
      ;;
  esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  if [[ $EUID -ne 0 ]]; then
    exec pkexec "$(realpath "$0")" "$@"
  fi
  main "$@"
fi
