#!/bin/bash
# Routes this Mac's AI API traffic through the sensor's AI tap (FR-25, --ai-inference-text), or undoes it.
#
#   scripts/ai_tap.sh on       trust the tenant AI-tap CA (login keychain) and point every enabled network service
#                              at the tap's PAC file: only AI provider hosts go through it, everything else goes
#                              direct, and when the tap is down AI hosts go direct too (nothing breaks)
#   scripts/ai_tap.sh off      restore each service's previous proxy setting and remove the CA
#   scripts/ai_tap.sh status   what is set, and whether the tap is listening
#   scripts/ai_tap.sh env      the environment lines CLI agents need (Node and Python ignore the system proxy)
#
# The sensor never changes system settings itself: this script is the explicit, reversible step. Changing network
# settings asks for an admin password (sudo); trusting the CA shows a macOS authorization dialog.
# Env: IESO_AI_TAP_PORT (default 8890), as given to the sensor with --ai-tap-port.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${IESO_AI_TAP_PORT:-8890}"
CA="$ROOT/backend/certs/out/aitap/ca.pem"
CA_NAME="Ieso AI Tap CA"
PAC="http://127.0.0.1:$PORT/ieso-ai-tap.pac"
STATE="$HOME/Library/Application Support/ieso/ai-tap"
KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
BUNDLE="$STATE/ca-bundle.pem"

services() {  # enabled network services, one per line ("*" marks a disabled one)
  networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*'
}

env_lines() {
  echo "# For CLI agents (Claude Code, Codex, Python SDKs), in the shell that starts them:"
  echo "export HTTPS_PROXY=http://127.0.0.1:$PORT"
  echo "export NODE_EXTRA_CA_CERTS=\"$CA\""
  echo "export SSL_CERT_FILE=\"$BUNDLE\"        # system roots + the AI-tap CA (Python, curl)"
  echo "export REQUESTS_CA_BUNDLE=\"$BUNDLE\""
}

case "${1:-status}" in
  on)
    [ -f "$CA" ] || "$ROOT/backend/certs/gen_certs.sh" ep-demo >/dev/null || { echo "could not make the CA"; exit 1; }
    command -v mitmdump >/dev/null || [ -x /opt/homebrew/bin/mitmdump ] || [ -x /usr/local/bin/mitmdump ] ||
      echo "note: mitmdump not found; install it with: brew install mitmproxy (the sensor runs it)"
    mkdir -p "$STATE"
    if ! security find-certificate -c "$CA_NAME" "$KEYCHAIN" >/dev/null 2>&1; then
      echo "trusting $CA_NAME in your login keychain (macOS asks to confirm)"
      security add-trusted-cert -r trustRoot -k "$KEYCHAIN" "$CA" || { echo "CA not trusted"; exit 1; }
    fi
    security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain > "$BUNDLE"
    cat "$CA" >> "$BUNDLE"
    while IFS= read -r svc; do
      saved="$STATE/$(echo "$svc" | tr '/ ' '__').proxy"
      if [ ! -f "$saved" ]; then  # the setting before the first "on": what "off" restores
        networksetup -getautoproxyurl "$svc" > "$saved" 2>/dev/null || continue
      fi
      sudo networksetup -setautoproxyurl "$svc" "$PAC" && echo "$svc: AI hosts via $PAC"
    done < <(services)
    env_lines
    echo "The sensor must run with --ai-inference-text (scripts/demo_up.sh adds it). Undo: scripts/ai_tap.sh off"
    ;;
  off)
    # Every service still pointing at the tap is reset, also disabled ones and those whose saved setting is gone.
    while IFS= read -r svc; do
      svc="${svc#\*}"
      saved="$STATE/$(echo "$svc" | tr '/ ' '__').proxy"
      cur="$(networksetup -getautoproxyurl "$svc" 2>/dev/null)"   # "Enabled: No" left behind routes nothing
      if [[ "$cur" == *ieso-ai-tap.pac* && "$cur" == *"Enabled: Yes"* ]]; then
        url="$( [ -f "$saved" ] && sed -n 's/^URL: //p' "$saved")"
        if [ -f "$saved" ] && grep -q '^Enabled: Yes' "$saved" && [ -n "$url" ] && [ "$url" != "(null)" ] &&
           [[ "$url" != *ieso-ai-tap.pac* ]]; then
          sudo networksetup -setautoproxyurl "$svc" "$url" && echo "$svc: proxy restored ($url)"
        else
          sudo networksetup -setautoproxystate "$svc" off && echo "$svc: automatic proxy off (as before)"
        fi
      fi
      rm -f "$saved"
    done < <(networksetup -listallnetworkservices | tail -n +2)
    # The tap itself: the sensor stops it, but a killed sensor can leave it behind.
    if pgrep -f "mitmdump.*ai_tap.py" >/dev/null; then
      pkill -f "mitmdump.*ai_tap.py" 2>/dev/null || sudo pkill -f "mitmdump.*ai_tap.py"
      echo "AI tap (mitmdump) stopped"
    fi
    if security find-certificate -c "$CA_NAME" "$KEYCHAIN" >/dev/null 2>&1; then
      security delete-certificate -c "$CA_NAME" "$KEYCHAIN" >/dev/null && echo "$CA_NAME removed from the keychain"
    fi
    rm -f "$BUNDLE"
    echo "unset HTTPS_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE   # in shells you set them in"
    ;;
  status)
    while IFS= read -r svc; do
      echo "$svc: $(networksetup -getautoproxyurl "$svc" | tr '\n' ' ')"
    done < <(services)
    pgrep -fl "mitmdump.*ai_tap.py" >/dev/null && echo "mitmdump: running" || echo "mitmdump: not running"
    security find-certificate -c "$CA_NAME" "$KEYCHAIN" >/dev/null 2>&1 && echo "CA: trusted" || echo "CA: not trusted"
    curl -sf -o /dev/null --max-time 2 "$PAC" && echo "tap: listening on 127.0.0.1:$PORT (serves its PAC)" ||
      echo "tap: not listening (the sensor runs it with --ai-inference-text)"
    ;;
  env) env_lines ;;
  *) echo "usage: scripts/ai_tap.sh on|off|status|env"; exit 2 ;;
esac
