#!/usr/bin/env bash
# install.sh — build and install kepr
#
# Usage:
#   chmod +x install.sh
#   ./install.sh            # system service where systemd runs, else user mode
#   ./install.sh --login    # user mode with unlock-at-login (see below)
#   ./install.sh --runit    # opt in to Kepr-owned runit daemon and SSH services
#
# What this does:
#   1. Build release binaries
#   2. Create 'kepr' system group
#   3. Add current user to 'kepr' group
#   4. Install binaries to /usr/local/bin
#   5. Install systemd services where available
#   6. Restart the selected system or user daemon

set -euo pipefail

LOGIN=false
RUNIT=false
for arg in "$@"; do
    case "$arg" in
        --login) LOGIN=true ;;
        --runit) RUNIT=true ;;
        *) echo "usage: $0 [--login | --runit]" >&2; exit 2 ;;
    esac
done
if $LOGIN && $RUNIT; then
    echo "--runit does not change PAM or unlock-at-login; do not combine it with --login" >&2
    exit 2
fi

GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; RST='\033[0m'
ok()   { echo -e "${GRN}  ✓  $*${RST}"; }
info() { echo -e "${CYN}  ·  $*${RST}"; }
warn() { echo -e "${YLW}  ⚠  $*${RST}"; }

INSTALL_USER="${SUDO_USER:-$USER}"
REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

run_install_user() {
    if [ "$(id -un)" = "$INSTALL_USER" ]; then
        "$@"
    else
        sudo -H -u "$INSTALL_USER" env XDG_RUNTIME_DIR="/run/user/$(id -u "$INSTALL_USER")" "$@"
    fi
}

echo -e "\n${CYN}━━━ Building kepr ━━━${RST}"
cargo build --release
cargo build --release -p kepr-gate
# pam_kepr.so is its own workspace (it links nothing from kepr). Built on every
# run: the module installs unconditionally below, because /etc/pam.d/system-auth
# may reference it whether or not --login is used.
cargo build --release --manifest-path crates/kepr-pam/Cargo.toml
ok "Build complete"

SYSTEM_MODE=false
if $RUNIT; then
    info "--runit: explicitly installing Kepr-owned user daemon and SSH services"
elif $LOGIN; then
    # Unlock at login is for the per-user daemon; the system service is
    # root's and is unlocked by root.
    info "--login: user mode with the per-user daemon unit (no system service)"
elif command -v systemctl >/dev/null 2>&1 && [ "$(ps -p 1 -o comm= 2>/dev/null)" = "systemd" ]; then
    SYSTEM_MODE=true
    echo -e "\n${CYN}━━━ Configuring optional system service ━━━${RST}"
    if ! getent group kepr > /dev/null 2>&1; then
        sudo groupadd --system kepr
        ok "Group 'kepr' created"
    fi
    sudo usermod -aG kepr "$INSTALL_USER"
    warn "Log out/in or run newgrp kepr for group membership"
else
    info "No systemd PID 1 detected; using self-contained user mode"
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "Installation requires Python 3.9 or newer for Kepr's signing adapter and socket-scoped service tools" >&2
    exit 1
fi
echo -e "\n${CYN}━━━ Installing binaries ━━━${RST}"
sudo install -o root -g root -m 0755 target/release/kepr /usr/local/bin/kepr
sudo install -o root -g root -m 0755 target/release/kepr-daemon /usr/local/bin/kepr-daemon
sudo install -o root -g root -m 0755 target/release/docker-credential-kepr /usr/local/bin/docker-credential-kepr
sudo install -o root -g root -m 0755 target/release/git-credential-kepr /usr/local/bin/git-credential-kepr
sudo install -o root -g root -m 0755 target/release/kepr-gate /usr/local/bin/kepr-gate
ok "kepr                    → /usr/local/bin/kepr"
ok "kepr-daemon             → /usr/local/bin/kepr-daemon"
ok "docker-credential-kepr  → /usr/local/bin/docker-credential-kepr"
ok "git-credential-kepr     → /usr/local/bin/git-credential-kepr"
ok "kepr-gate               → /usr/local/bin/kepr-gate"
if ! $RUNIT; then
    if [[ -e /usr/local/bin/kepr-ssh-keygen || -L /usr/local/bin/kepr-ssh-keygen ]]; then
        warn "Existing kepr-ssh-keygen left unchanged; --runit explicitly backs up and replaces this adapter"
    else
        sudo install -o root -g root -m 0755 scripts/kepr-ssh-keygen /usr/local/bin/kepr-ssh-keygen
    fi
fi

# Where this system keeps PAM modules: next to pam_unix.so.
# The module installs on every run: /etc/pam.d/system-auth may reference
# pam_kepr.so regardless of how the daemon runs, and a missing module logs
# "PAM unable to dlopen" on each session.
if ! PAM_UNIX="$(find /lib* /usr/lib* -name pam_unix.so -print -quit 2>/dev/null)"; then
    PAM_UNIX=""
fi
if [ -n "$PAM_UNIX" ]; then
    PAM_DIR="$(dirname "$PAM_UNIX")"
    sudo install -o root -g root -m 0755 crates/kepr-pam/target/release/libpam_kepr.so "$PAM_DIR/pam_kepr.so"
    ok "pam_kepr.so → $PAM_DIR/pam_kepr.so"
else
    warn "no pam_unix.so found, so the PAM module location is unknown: not installing pam_kepr.so"
    PAM_DIR=""
fi

# Where this system keeps PAM modules: next to pam_unix.so.
# The module installs on every run: /etc/pam.d/system-auth may reference
# pam_kepr.so regardless of how the daemon runs, and a missing module logs
# "PAM unable to dlopen" on each session.
if ! PAM_UNIX="$(find /lib* /usr/lib* -name pam_unix.so -print -quit 2>/dev/null)"; then
    PAM_UNIX=""
fi
if [ -n "$PAM_UNIX" ]; then
    PAM_DIR="$(dirname "$PAM_UNIX")"
    sudo install -o root -g root -m 0755 crates/kepr-pam/target/release/libpam_kepr.so "$PAM_DIR/pam_kepr.so"
    ok "pam_kepr.so → $PAM_DIR/pam_kepr.so"
else
    warn "no pam_unix.so found, so the PAM module location is unknown: not installing pam_kepr.so"
    PAM_DIR=""
fi


# Phase 2 ε: install the polkit action so creds set with
# `--requires-consent` can prompt the user via the desktop's
# polkit agent. Without this file, pkcheck denies the action
# unconditionally and every consent-flagged cred reads as
# "credential unavailable" (fail-closed).
if [ -d /usr/share/polkit-1/actions ]; then
    sudo cp systemd/polkit/io.kepr.policy /usr/share/polkit-1/actions/io.kepr.policy
    sudo chown root:root /usr/share/polkit-1/actions/io.kepr.policy
    sudo chmod 644 /usr/share/polkit-1/actions/io.kepr.policy
    ok "polkit action io.kepr.read-credential → /usr/share/polkit-1/actions/io.kepr.policy"
else
    warn "polkit not installed — --requires-consent flag will deny all reads"
    warn "install policykit-1 (or your distro's equivalent) and re-run install.sh"
fi

# Agent sandbox: Ubuntu 24.04+ restricts unprivileged user namespaces
# via AppArmor. The kepr profile grants `userns` to /usr/local/bin/kepr
# only, so `kepr agent run` can build its sandbox.
if [ -d /etc/apparmor.d ] && command -v apparmor_parser >/dev/null 2>&1; then
    sudo install -o root -g root -m 0644 packaging/apparmor/kepr /etc/apparmor.d/kepr
    if sudo apparmor_parser -r /etc/apparmor.d/kepr 2>/dev/null; then
        ok "AppArmor profile (agent sandbox) → /etc/apparmor.d/kepr"
    else
        warn "AppArmor profile installed but not loaded; run: sudo apparmor_parser -r /etc/apparmor.d/kepr"
    fi
fi

echo -e "\n${CYN}━━━ Removing legacy kepr plugins ━━━${RST}"
INSTALL_HOME="$(getent passwd "$INSTALL_USER" | cut -d: -f6)"
if [ -z "$INSTALL_HOME" ]; then
    INSTALL_HOME="/home/$INSTALL_USER"
fi
# Kepr no longer ships or installs harness plugins. Remove any kepr-owned
# plugin copies left by older installs; never touch user plugin data.
OMP_EXT="$INSTALL_HOME/.config/omp/agent/extensions/kepr"
GROK_PLUGIN="$INSTALL_HOME/.local/share/kepr/plugins/grok/kepr"
if [ -d "$OMP_EXT" ]; then
    rm -rf -- "$OMP_EXT"
    ok "removed legacy OMP kepr extension → $OMP_EXT"
else
    info "no legacy OMP kepr extension found"
fi
if command -v grok >/dev/null 2>&1; then
    run_install_user grok plugin uninstall kepr >/dev/null 2>&1 ||         run_install_user grok plugin remove kepr >/dev/null 2>&1 || true
fi
if [ -d "$GROK_PLUGIN" ]; then
    rm -rf -- "$GROK_PLUGIN"
    rmdir --ignore-fail-on-non-empty "$INSTALL_HOME/.local/share/kepr/plugins/grok"         "$INSTALL_HOME/.local/share/kepr/plugins" 2>/dev/null || true
    ok "removed legacy Grok kepr plugin → $GROK_PLUGIN"
else
    info "no legacy Grok kepr plugin found"
fi

echo -e "\n${CYN}━━━ Installing shell completion ━━━${RST}"
# Prefer the directory bash-completion itself advertises via pkg-config;
# fall back to the Debian/Ubuntu default. Skip with a warning if the
# parent path isn't present — the system likely has no bash-completion
# installed and the script would do nothing useful.
if ! BASH_COMPDIR="$(pkg-config --variable=completionsdir bash-completion 2>/dev/null)"; then
    BASH_COMPDIR=""
fi
if [[ -z "$BASH_COMPDIR" ]]; then
    BASH_COMPDIR="/usr/share/bash-completion/completions"
fi
if [[ -d "$(dirname "$BASH_COMPDIR")" ]]; then
    sudo install -d -m 0755 "$BASH_COMPDIR"
    sudo install -m 0644 completions/kepr.bash "$BASH_COMPDIR/kepr"
    ok "bash completion → $BASH_COMPDIR/kepr"
    info "Reload: source $BASH_COMPDIR/kepr   (or open a new shell)"
else
    warn "bash-completion not detected — skipping completion install"
fi

warn "Restarting Kepr stops active agent gates; passphrase-protected stores may need unlocking again"
if $SYSTEM_MODE; then
    echo -e "\n${CYN}━━━ Installing systemd service ━━━${RST}"
    sudo cp systemd/kepr.service /etc/systemd/system/kepr.service
    # Agent sessions under the system daemon run in their own service
    # (unprivileged dynamic user with network access, no store access).
    sudo cp systemd/kepr-gate.service /etc/systemd/system/kepr-gate.service
    sudo systemctl daemon-reload
    sudo systemctl enable kepr-gate.service
    sudo systemctl restart kepr-gate.service
    # Scheduled rotations (T12.50): the system daemon never runs user
    # rotators, so each user's own timer runs `kepr rotate --due`.
    sudo install -d -m 0755 /usr/lib/systemd/user
    sudo install -m 0644 systemd/user/kepr-rotate.service systemd/user/kepr-rotate.timer \
        systemd/user/kepr-secret-service.service /usr/lib/systemd/user/
    # Multi-device sync on a schedule: opt-in per user, like the rotation timer.
    sudo install -m 0644 systemd/user/kepr-sync.service systemd/user/kepr-sync.timer /usr/lib/systemd/user/
    sudo systemctl enable kepr.service
    sudo systemctl restart kepr.service
    sleep 1
    if sudo systemctl is-active --quiet kepr.service; then
        ok "kepr.service is running"
        # Point every login shell's kepr (and the credential helpers) at
        # the system daemon instead of auto-starting a per-user one.
        echo 'export KEPR_SYSTEM_MODE=1' | sudo tee /etc/profile.d/kepr.sh >/dev/null
        sudo chmod 0644 /etc/profile.d/kepr.sh
        ok "KEPR_SYSTEM_MODE=1 for login shells → /etc/profile.d/kepr.sh"
        info "Scheduled rotations (kepr rotate NAME --every DUR) need, per user: systemctl --user enable --now kepr-rotate.timer"
        info "Paired devices (kepr device, kepr sync remote-add) stay in step with, per user: systemctl --user enable --now kepr-sync.timer"
    else
        echo "kepr.service failed to start:" >&2
        sudo journalctl -u kepr.service -n 20 --no-pager >&2
        exit 1
    fi
else
    info "User-mode daemon restart follows the optional login setup"
fi

if $LOGIN; then
    echo -e "\n${CYN}━━━ Unlock at login ━━━${RST}"
    # The user manager runs the daemon (and optionally the ssh-agent) with
    # the session, so a login can hand the daemon the password.
    sudo install -d -m 0755 /usr/lib/systemd/user
    sudo install -m 0644 systemd/user/kepr-daemon.service systemd/user/kepr-ssh-agent.service \
        systemd/user/kepr-secret-service.service \
        systemd/user/kepr-rotate.service systemd/user/kepr-rotate.timer /usr/lib/systemd/user/
    ok "user units → /usr/lib/systemd/user (kepr-daemon, kepr-ssh-agent, kepr-secret-service, kepr-rotate)"

    # The module itself installed unconditionally above; --login only enables
    # the distro profile that wires it into the interactive PAM stack.
    if [ -n "${PAM_DIR:-}" ] && [ -d /usr/share/pam-configs ] && command -v pam-auth-update >/dev/null 2>&1; then
        sudo install -o root -g root -m 0644 packaging/pam-configs/kepr /usr/share/pam-configs/kepr
        if sudo pam-auth-update --package --enable kepr; then
            ok "pam-auth-update profile kepr enabled (auth, password, interactive sessions)"
        else
            warn "could not enable the profile; run: sudo pam-auth-update --enable kepr"
        fi
    elif [ -n "${PAM_DIR:-}" ]; then
        warn "no pam-auth-update here: add pam_kepr.so to your PAM services by hand"
        warn "(optional, after the module that checks the password; see the login-unlock guide)"
    fi

    if command -v systemctl >/dev/null 2>&1 && run_install_user systemctl --user daemon-reload 2>/dev/null; then
        if run_install_user systemctl --user enable kepr-daemon.service >/dev/null 2>&1; then
            ok "kepr-daemon.service enabled for $INSTALL_USER"
        else
            warn "could not enable kepr-daemon.service; run: systemctl --user enable kepr-daemon.service"
        fi
    else
        info "No systemd user manager here; restarting the standalone user daemon"
    fi
fi

if $RUNIT; then
    sudo python3 "$REPO_DIR/scripts/install-runit.py" --user "$INSTALL_USER" \
        --runtime "${XDG_RUNTIME_DIR:-/run/user/$(id -u "$INSTALL_USER")}" \
        --profile "${KEPR_PROFILE:-default}" --cutover --enable --replace-existing --replace-user-adapter
elif ! $SYSTEM_MODE; then
    echo -e "\n${CYN}━━━ Restarting user daemon ━━━${RST}"
    if [[ "${KEPR_PROFILE:-default}" = "default" ]] &&
        command -v systemctl >/dev/null 2>&1 &&
        run_install_user systemctl --user cat kepr-daemon.service >/dev/null 2>&1; then
        run_install_user systemctl --user daemon-reload
        run_install_user systemctl --user stop kepr-daemon.service
        run_install_user python3 "$REPO_DIR/scripts/restart-user-daemon.py" \
            /usr/local/bin/kepr-daemon --stop-only
        run_install_user systemctl --user restart kepr-daemon.service
        run_install_user systemctl --user is-active --quiet kepr-daemon.service
        run_install_user env -u KEPR_SYSTEM_MODE /usr/local/bin/kepr ping >/dev/null
    else
        run_install_user python3 "$REPO_DIR/scripts/restart-user-daemon.py" \
            /usr/local/bin/kepr-daemon
    fi
    ok "Installed user daemon is running"
fi

echo -e "\n${CYN}━━━ Setup complete ━━━${RST}"
echo -e "
  ${GRN}kepr is ready.${RST}

  First, reload your group membership:
    ${CYN}newgrp kepr${RST}
    or log out and back in

  Then test:
    ${CYN}kepr set TEST_KEY --generate${RST}
    ${CYN}kepr get TEST_KEY${RST}
    ${CYN}kepr list${RST}

  View audit log:
    ${CYN}journalctl -t kepr-daemon -f${RST}

  Give a command a secret without exporting it into your shell:
    ${CYN}kepr exec --env OPENCLAW_GATEWAY_TOKEN -- your-command${RST}

  Run an AI agent with sealed keys it never sees:
    ${CYN}kepr agent add ANTHROPIC_API_KEY && kepr agent run claude${RST}
"
echo -e "  Use kepr as the desktop's Secret Service (instead of GNOME Keyring or KWallet):
    ${CYN}kepr secret-service takeover${RST}       # imports the current keyring first; \`restore\` undoes it
"
if $LOGIN; then
echo -e "  Finish unlock at login:
    ${CYN}kepr lock${RST}                         # passphrase = your login password
    ${CYN}kepr login-unlock on --ssh-agent${RST}  # then log out and in once
    ${CYN}kepr login-unlock status${RST}          # shows what is still missing
"
fi
