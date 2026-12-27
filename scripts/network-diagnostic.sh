#!/usr/bin/env bash
# eclipse: description: Check the default route, DNS and HTTPS connectivity without changing settings.
# eclipse: tags: mac, network, diagnostic
# eclipse: param: --host <hostname> DNS/HTTPS test host, default example.com
# eclipse: param: --verbose show command details
# eclipse: param: --help show what is tested
set -euo pipefail
TEST_HOST="example.com"
VERBOSE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) [[ $# -ge 2 ]] || { echo 'Missing --host value' >&2; exit 2; }; TEST_HOST="$2"; shift 2 ;;
    --verbose) VERBOSE=1; shift ;;
    --help|-h) printf '%s\n' 'Usage: network-diagnostic.sh [--host example.com] [--verbose]' 'Read-only. Contacts your DNS resolver and sends one HTTPS request to the chosen host.'; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
  esac
done
[[ "$TEST_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$ && "$TEST_HOST" != *..* ]] || { echo 'Use a hostname, without a URL, port or spaces.' >&2; exit 2; }
[[ "$(uname -s)" == Darwin ]] || { echo 'This diagnostic requires macOS.' >&2; exit 2; }
printf 'NETWORK DIAGNOSTIC\nTarget: %s\nThis contacts your DNS resolver and the target over HTTPS. No settings are changed.\n\n' "$TEST_HOST"
ISSUES=0
if ROUTE_OUTPUT=$(route -n get default 2>&1); then
  echo '[READY] A default route exists. This alone does not prove Internet access.'
else
  echo '[REVIEW] No default route was found. Check Wi-Fi/Ethernet and VPN settings.'
  ISSUES=$((ISSUES + 1))
fi
[[ "$VERBOSE" -eq 0 ]] || printf '%s\n' "$ROUTE_OUTPUT"
if command -v dig >/dev/null 2>&1; then
  if DNS_OUTPUT=$(dig +time=3 +tries=1 +short "$TEST_HOST" A 2>&1) && [[ -n "$DNS_OUTPUT" && "$DNS_OUTPUT" != *';;'* ]]; then
    echo '[READY] DNS returned an answer for the chosen host.'
  else
    echo '[REVIEW] DNS did not return a usable answer. The host or DNS service may be unavailable.'
    ISSUES=$((ISSUES + 1))
  fi
  [[ "$VERBOSE" -eq 0 ]] || printf '%s\n' "$DNS_OUTPUT"
else
  echo '[NOT CHECKED] dig is unavailable; the separate DNS test was skipped.'
  ISSUES=$((ISSUES + 1))
fi
if command -v curl >/dev/null 2>&1; then
  if HTTP_CODE=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' --connect-timeout 5 --max-time 12 --proto '=https' "https://${TEST_HOST}/"); then
    printf '[READY] HTTPS reached this host (HTTP %s). Other sites may behave differently.\n' "$HTTP_CODE"
  else
    echo '[REVIEW] HTTPS failed. Possible causes include the target server, DNS, a proxy, VPN, firewall or certificate configuration.'
    ISSUES=$((ISSUES + 1))
  fi
else
  echo '[NOT CHECKED] curl is unavailable; HTTPS was not tested.'
  ISSUES=$((ISSUES + 1))
fi
printf '\n%s checks need review or could not run.\n' "$ISSUES"
[[ "$ISSUES" -eq 0 ]]
