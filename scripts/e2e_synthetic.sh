#!/usr/bin/env bash
# Offline end-to-end check of the real `reconmatrix scan` pipeline — no real target, no
# network traffic.
#
# * Runs inside a fresh network namespace (`unshare -rn`): only loopback exists, so no
#   plugin can reach the internet. The script refuses to run if that isolation is
#   unavailable.
# * Scans the RFC 6761 reserved name `reconmatrix-e2e.test` (never resolvable).
# * Shim executables stand in for subfinder/assetfinder/dnsx/httpx/naabu/gau/waybackurls and
#   replay tests/fixtures (rewritten to the test domain). gau also emits an out-of-scope URL
#   (must be dropped) and waybackurls fails on purpose (must be isolated).
# * Every other tool is hidden from PATH, so those plugins exercise the "missing binary"
#   path; the pure-Python network plugins exercise their failure paths.
#
# Usage: scripts/e2e_synthetic.sh [output-dir]      (default: a new temp dir)
# Writes nothing outside the output dir; never touches ~/.reconmatrix (HOME is redirected).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURES="${ROOT}/tests/fixtures"
OUT="${1:-$(mktemp -d -t reconmatrix-e2e.XXXXXX)}"
DOMAIN="reconmatrix-e2e.test"
RECONMATRIX="${ROOT}/.venv/bin/reconmatrix"

[[ -x "$RECONMATRIX" ]] || { echo "error: ${RECONMATRIX} missing — run scripts/setup_linux.sh" >&2; exit 1; }
if ! unshare -rn true 2>/dev/null; then
    echo "error: cannot create an isolated network namespace (unshare -rn); refusing to run" \
         "a scan that could reach the network." >&2
    exit 1
fi

SHIMS="${OUT}/shims"
mkdir -p "$SHIMS" "${OUT}/home"

replay() {  # replay <binary> <fixture> [reads-stdin]
    local drain=""
    [[ "${3:-}" == "stdin" ]] && drain="cat >/dev/null"
    printf '#!/bin/sh\n%s\nsed "s/example\\.com/%s/g" "%s"\n' "$drain" "$DOMAIN" "$FIXTURES/$2" \
        > "$SHIMS/$1"
}
replay subfinder subfinder_output.txt
replay assetfinder assetfinder_output.txt
replay dnsx dnsx_output.jsonl stdin
replay httpx httpx_output.jsonl stdin
cat > "$SHIMS/naabu" <<'EOF'
#!/bin/sh
cat >/dev/null
echo '{"ip":"104.20.23.154","port":443,"protocol":"tcp"}'
echo '{"ip":"104.20.23.154","port":8443,"protocol":"tcp"}'
echo 'not-json garbage line'
EOF
cat > "$SHIMS/gau" <<EOF
#!/bin/sh
cat >/dev/null
printf '%s\n' \\
  'https://${DOMAIN}/login?next=/admin' \\
  'https://www.${DOMAIN}/api/v1/users?id=1' \\
  'https://${DOMAIN}/static/app.js' \\
  'https://dev.${DOMAIN}/.env' \\
  'https://${DOMAIN}/a&quot;https://${DOMAIN}/b' \\
  'https://evil.other.tld/out-of-scope' \\
  '%%%garbage'
EOF
printf '#!/bin/sh\ncat >/dev/null\necho "simulated upstream failure" >&2\nexit 1\n' \
    > "$SHIMS/waybackurls"
chmod +x "$SHIMS"/*

# PATH: shims + the venv + a minimal system dir set holding no recon tools.
SAFE_BIN="${OUT}/sysbin"
mkdir -p "$SAFE_BIN"
for tool in sh cat sed env; do ln -sf "$(command -v "$tool")" "$SAFE_BIN/$tool"; done

echo "==> Scanning ${DOMAIN} offline (output: ${OUT})"
set +e
unshare -rn sh -c "ip link set lo up 2>/dev/null; \
    HOME='${OUT}/home' PATH='${SHIMS}:${ROOT}/.venv/bin:${SAFE_BIN}' \
    '${RECONMATRIX}' scan '${DOMAIN}' --yes --mode fast --workspace-dir '${OUT}/workspace'" \
    > "${OUT}/scan.log" 2>&1
status=$?
set -e
tail -n 3 "${OUT}/scan.log"
WS="$(find "${OUT}/workspace" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
echo "==> exit=${status} workspace=${WS}"
[[ $status -eq 0 && -n "$WS" ]] || exit 1

fail=0
check() { if eval "$2"; then echo "  PASS  $1"; else echo "  FAIL  $1"; fail=1; fi; }
check "report.html written" "[[ -s '${WS}/reports/report.html' ]]"
check "recon_export.json written" "[[ -s '${WS}/next-stage/recon_export.json' ]]"
check "subdomains discovered" "grep -q 'www.${DOMAIN}' '${WS}/subdomains.txt'"
check "merged URL split into two rows" \
      "grep -qx 'https://${DOMAIN}/a' '${WS}/urls.txt' && grep -qx 'https://${DOMAIN}/b' '${WS}/urls.txt'"
check "out-of-scope URL never stored" "! grep -rq 'evil.other.tld' '${WS}/urls.txt' '${WS}/next-stage'"
check "out-of-scope drop logged" "grep -q out_of_scope_urls_dropped '${WS}/logs/scan.log'"
check "failing tool isolated (waybackurls)" \
      "grep -q '\"plugin\": \"waybackurls\".*\"status\": \"failed\"' '${WS}/logs/scan.log'"
check "missing tools skipped, not fatal" "grep -q 'binary not found on \$PATH' '${WS}/logs/scan.log'"
check "recon_export carries correlation + api sections" \
      "grep -q '\"correlation\"' '${WS}/next-stage/recon_export.json' && grep -q '\"api_endpoints\"' '${WS}/next-stage/recon_export.json'"
check "recursive crawler ran" "grep -q '\"plugin\": \"recursive-crawl\".*\"status\": \"success\"' '${WS}/logs/scan.log'"

# --- Multi-target + IP/CIDR: three isolated scans, combined index, IP seed -------------
echo "==> Multi-target + IP scope (offline)"
MT="${OUT}/multi"
unshare -rn sh -c "ip link set lo up 2>/dev/null; \
    HOME='${OUT}/home' PATH='${SHIMS}:${ROOT}/.venv/bin:${SAFE_BIN}' \
    '${RECONMATRIX}' scan 'a-${DOMAIN}, b-${DOMAIN}, 10.0.0.0/30' --yes --mode fast \
    --workspace-dir '${MT}' --disable crtsh" > "${OUT}/multi.log" 2>&1
check "multi-target index written" "[[ -s '${MT}/scan_index.json' ]]"
check "three isolated scans completed" \
      "[[ \$(grep -c '\"status\": \"completed\"' '${MT}/scan_index.json') -eq 3 ]]"
IPWS="$(find "${MT}" -maxdepth 1 -type d -name '10.0.0.0_30*' | head -n1)"
check "IP/CIDR scope seeded host IPs" \
      "[[ -n '${IPWS}' ]] && grep -qx '10.0.0.1' '${IPWS}/origin_ips.txt' && grep -qx '10.0.0.2' '${IPWS}/origin_ips.txt'"

# --- Scope file with a URL entry (the reported https://...  rejection) -----------------
echo "==> Scope file with a URL entry (offline)"
SF="${OUT}/scope.txt"
printf '# client scope\nhttps://%s/\n# a comment\n\n%s\n' "${DOMAIN}" "${DOMAIN}" > "${SF}"
SFOUT="${OUT}/scopefile"
unshare -rn sh -c "ip link set lo up 2>/dev/null; \
    HOME='${OUT}/home' PATH='${SHIMS}:${ROOT}/.venv/bin:${SAFE_BIN}' \
    '${RECONMATRIX}' scan --scope-file '${SF}' --yes --mode fast \
    --workspace-dir '${SFOUT}' --disable crtsh" > "${OUT}/scopefile.log" 2>&1
sf_status=$?
check "scope file with URL entry is accepted (not rejected)" "[[ ${sf_status} -eq 0 ]]"
check "URL entry + bare domain dedupe to a single scan workspace" \
      "[[ \$(find '${SFOUT}' -maxdepth 1 -mindepth 1 -type d | wc -l) -eq 1 ]]"
SFWS="$(find "${SFOUT}" -maxdepth 1 -mindepth 1 -type d | head -n1)"
check "scope-file scan produced a report for the host" "[[ -s '${SFWS}/reports/report.html' ]]"
check "scope-file scan is scoped to the host only (no path/port in scope)" \
      "python3 -c \"import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get('scope_root_domains')==['${DOMAIN}'] else 1)\" '${SFWS}/reports/report.json'"

exit $fail
