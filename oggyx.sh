#!/usr/bin/env bash
set -uo pipefail

INPUT="${1:-}"
VERBOSE=false
if [[ "${2:-}" == "-v" ]]; then
  VERBOSE=true
fi

# ---------- Colors ----------
RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
BLUE='\033[1;36m'
NC='\033[0m'

ok() { echo -e " ${GREEN}✓${NC} $1"; }
warn() { echo -e " ${YELLOW}⚠${NC} $1"; }
bad() { echo -e " ${RED}✗${NC} $1"; }
section() { echo -e "\n${BLUE}$1${NC}"; }
info() { echo -e " ${BLUE}→${NC} $1"; }

check_cert_expiry() {
  local enddate="$1"

  local raw_date
  raw_date="$(echo "$enddate" | sed 's/notAfter=//')"

  local expiry_epoch now_epoch diff_days
  expiry_epoch="$(date -d "$raw_date" +%s 2>/dev/null || echo 0)"
  now_epoch="$(date +%s)"

  [[ "$expiry_epoch" -eq 0 ]] && { echo "$enddate"; return; }

  diff_days=$(( (expiry_epoch - now_epoch) / 86400 ))

  if (( diff_days < 0 )); then
    CERT_EXPIRED=true
    echo -e "${RED} → $enddate (EXPIRED)${NC}"
  elif (( diff_days <= 60 )); then
    CERT_EXPIRING=true
    echo -e "${YELLOW} → $enddate (Expiring in ${diff_days} days)${NC}"
  else
    echo " → $enddate"
  fi
}

# ---------- Execution timestamp ----------
EXECUTED_AT="$(date '+%Y-%m-%d %H:%M:%S')"
echo -e "${BLUE}[*] Executed at: $EXECUTED_AT${NC}"

# ---------- Loader ----------
spinner() {
  local pid=$1
  local delay=0.12
  local spinstr='|/-\'
  while kill -0 "$pid" 2>/dev/null; do
    local temp=${spinstr#?}
    printf " ${BLUE}→${NC} Running testssl... [%c]\r" "$spinstr"
    spinstr=$temp${spinstr%"$temp"}
    sleep $delay
  done
  printf " ${BLUE}→${NC} Running testssl... done\n"
}

# ---------- Input check ----------
if [[ -z "$INPUT" || ! -f "$INPUT" ]]; then
  echo -e "${YELLOW}Usage: ./oggyx.sh <list.txt>${NC}"
  exit 1
fi

# ---------- Tool detection ----------
HTTPX_BIN="$(command -v httpx-toolkit || command -v httpx || true)"
TESTSSL_BIN="$(command -v testssl || command -v testssl.sh || true)"
OPENSSL_BIN="$(command -v openssl || true)"
JQ_BIN="$(command -v jq || true)"

echo -e "${BLUE}[*] Loaded targets from $INPUT${NC}"

# ---------- Client name for report ----------
read -rp "[?] Enter client name for report: " CLIENT_NAME
CLIENT_NAME="${CLIENT_NAME:-report}"

# sanitize client name
CLIENT_NAME="$(echo "$CLIENT_NAME" | tr ' ' '_' | tr -cd '[:alnum:]_-')"

# date only (no time)
TIMESTAMP="$(date +%Y-%m-%d)"
REPORT_FILE="oggyx_${CLIENT_NAME}_${TIMESTAMP}.html"

cat > "$REPORT_FILE" <<EOF
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>OggyX TLS Report</title>
<style>
body{font-family:Arial;background:#0b0f14;color:#e6edf3}
.container{width:95%;margin:auto}
.domain{border:1px solid #30363d;border-radius:8px;margin:15px 0;background:#11161c}
.domain-header{padding:12px;cursor:pointer;font-weight:bold;background:#161b22}
.domain-content{display:none;padding:15px;white-space:pre-wrap;font-family:monospace}
.ok{color:#3fb950}
.warn{color:#d29922}
.bad{color:#f85149;font-weight:bold}
button{margin:10px 5px;padding:8px 14px;background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;cursor:pointer}
</style>
<script>
function toggle(id){
  var e=document.getElementById(id);
  e.style.display=(e.style.display==="none")?"block":"none";
}
function expandAll(){
  document.querySelectorAll('.domain-content').forEach(e=>e.style.display='block');
}
function collapseAll(){
  document.querySelectorAll('.domain-content').forEach(e=>e.style.display='none');
}
</script>
</head>
<body>
<div class="container">
<h2>OggyX Scan Report</h2>
<p><b>Executed at:</b> $EXECUTED_AT</p>
<p><b>Loaded targets from:</b> $INPUT</p>
<button onclick="expandAll()">Expand All</button>
<button onclick="collapseAll()">Collapse All</button>
EOF

# ---------- Preconditions ----------
[[ -z "$HTTPX_BIN" ]] && { warn "httpx not found — aborting"; exit 1; }
[[ -z "$JQ_BIN" ]] && { warn "jq not found — aborting"; exit 1; }

section "HTTPX — ACCESSIBILITY & BANNER"

HTTPX_OUT="$(mktemp)"

"$HTTPX_BIN" -l "$INPUT" \
  -silent \
  -status-code \
  -title \
  -server \
  -follow-redirects \
  -json > "$HTTPX_OUT" 2>/dev/null || true

if [[ ! -s "$HTTPX_OUT" ]]; then
  warn "No alive hosts detected"
  rm -f "$HTTPX_OUT"
  exit 0
fi

# ================= LOOP =================
while IFS= read -r line; do
  url="$(echo "$line" | jq -r '.url // empty')"
  status="$(echo "$line" | jq -r '.status_code // empty')"
  server="$(echo "$line" | jq -r '.webserver // empty')"

  [[ -z "$url" ]] && continue

  echo -e "\n${GREEN}========== $url ==========${NC}"

  DOMAIN_ID="$(echo "$url" | sed 's/[^a-zA-Z0-9]/_/g')"
  HTML_TMP=""
  
  CERT_EXPIRED=false
  CERT_EXPIRING=false

  # ---------- ACCESSIBILITY ----------
  section "ACCESSIBILITY (httpx)"
  if [[ -n "$status" ]]; then
    ok "Reachable (HTTP $status)"
  else
    ok "Reachable"
  fi

  # ---------- SERVER ----------
  section "SERVER (httpx)"
  if [[ -n "$server" && "$server" != "null" ]]; then
    warn "Server banner exposed: $server"
  else
    ok "Server banner hidden"
  fi

  # ---------- Extract host + port ----------
  hostport="$(echo "$url" | sed -E 's#^[a-zA-Z]+://##' | cut -d/ -f1)"
  host="${hostport%%:*}"
  port="${hostport##*:}"
  [[ "$host" == "$port" ]] && port=443

  HTTPS_AVAILABLE=false
  [[ "$url" == https://* ]] && HTTPS_AVAILABLE=true

  # ---------- CERTIFICATE ----------
  
  section "CERTIFICATE"
  if $HTTPS_AVAILABLE && [[ -n "$OPENSSL_BIN" ]]; then
    CERT_DATA="$(
      echo | openssl s_client \
        -connect "${host}:${port}" \
        -servername "$host" \
        2>/dev/null \
      | openssl x509 -noout -subject -issuer -enddate 2>/dev/null || true
    )"

    if [[ -n "$CERT_DATA" ]]; then
      while IFS= read -r cert_line; do
        if [[ "$cert_line" == notAfter=* ]]; then
          check_cert_expiry "$cert_line"
        else
          echo " → $cert_line"
        fi
      done <<< "$CERT_DATA"
    fi
  fi

  # ---------- TESTSSL ----------
  section "TLS CONFIGURATION (testssl)"
  if ! $HTTPS_AVAILABLE || [[ -z "$TESTSSL_BIN" ]]; then
    continue
  fi

  TLS_TMP="$(mktemp)"

  if $VERBOSE; then
    echo -e "${BLUE}→ Running testssl...${NC}"
    "$TESTSSL_BIN" \
      --warnings batch \
      --fast \
      --parallel \
      --sneaky \
      "${host}:${port}" > "$TLS_TMP" 2>&1
    echo -e "${GREEN}✔ testssl scan completed${NC}"
  else
    "$TESTSSL_BIN" \
      --warnings batch \
      --fast \
      --parallel \
      --sneaky \
      "${host}:${port}" > "$TLS_TMP" 2>&1 &
    TESTSSL_PID=$!
    spinner $TESTSSL_PID
    wait $TESTSSL_PID
    echo -e "${GREEN}✔ testssl scan completed${NC}"
  fi

  [[ ! -s "$TLS_TMP" ]] && { rm -f "$TLS_TMP"; continue; }

  # ---------- Risk classification (low false positives) ----------
  HAS_VULN=false
  HAS_WEAK=false

  if grep -Eqi 'VULNERABLE' "$TLS_TMP" && ! grep -Eqi 'not vulnerable \(OK\)' "$TLS_TMP"; then
  	HAS_VULN=true
  fi

  if grep -Eqi 'potentially NOT ok|LOW:|Triple DES|CBC ciphers|RC4' "$TLS_TMP"; then
    HAS_WEAK=true
  fi

  if $CERT_EXPIRED || $HAS_VULN; then
     RISK_CLASS="bad"
     RISK_LABEL="REVIEW"
  elif $CERT_EXPIRING || $HAS_WEAK; then
     RISK_CLASS="warn"
     RISK_LABEL="CHECK"
 else
     RISK_CLASS="ok"
     RISK_LABEL="OK"
 fi

  # ---------- Terminal output control ----------
  if $VERBOSE; then
    echo
    echo -e "${BLUE}Testing protocols via sockets${NC}"
    grep -E "SSLv2|SSLv3|TLS 1\.0|TLS 1\.1|TLS 1\.2|TLS 1\.3|NPN/SPDY|ALPN" "$TLS_TMP"

    echo
    echo -e "${BLUE}Testing cipher categories${NC}"
    grep -E "NULL ciphers|Anonymous NULL|Export ciphers|LOW:|Triple DES|CBC ciphers|Strong encryption" "$TLS_TMP"

    echo
    echo -e "${BLUE}Testing vulnerabilities${NC}"
    grep -E "Heartbleed|CCS |Ticketbleed|ROBOT|Secure Renegotiation|CRIME|BREACH|POODLE|TLS_FALLBACK_SCSV|SWEET32|FREAK|DROWN|LOGJAM|BEAST|LUCKY13|Winshock|RC4" "$TLS_TMP"
  fi

  HTML_TMP+="TLS FINDINGS\n$(grep -E "Heartbleed|ROBOT|BREACH|LUCKY13|RC4|SSLv|TLS 1\." "$TLS_TMP")\n"

  # ---------- Build clean HTML exactly like terminal ----------
  HTML_BLOCK="$(
    {
      echo "ACCESSIBILITY (httpx)"
      if [[ -n "$status" ]]; then
        echo "✓ Reachable (HTTP $status)"
      else
        echo "✓ Reachable"
      fi

      echo
      echo "SERVER (httpx)"
      if [[ -n "$server" && "$server" != "null" ]]; then
        echo "⚠ Server banner exposed: $server"
      else
        echo "✓ Server banner hidden"
      fi

      echo
      echo "CERTIFICATE"
      if [[ -n "${CERT_DATA:-}" ]]; then
        echo "$CERT_DATA"
      fi

      echo
      echo "TLS CONFIGURATION (testssl)"
      grep -E "Testing protocols via sockets|SSLv2|SSLv3|TLS 1\.|ALPN|NULL ciphers|Anonymous NULL|Export ciphers|LOW:|Triple DES|CBC ciphers|Strong encryption|Heartbleed|CCS |Ticketbleed|ROBOT|Secure Renegotiation|CRIME|BREACH|POODLE|TLS_FALLBACK_SCSV|SWEET32|FREAK|DROWN|LOGJAM|BEAST|LUCKY13|Winshock|RC4" "$TLS_TMP" | awk '!seen[$0]++'
    } | sed -r 's/\x1B\[[0-9;]*[mK]//g'
  )"

  # ---------- HTML escape ----------
  HTML_BLOCK="$(echo "$HTML_BLOCK" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')"

  # ---------- Highlighting ----------
  HTML_BLOCK="$(echo "$HTML_BLOCK" | sed -E \
    -e 's/(not vulnerable \(OK\))/\<span class="ok">\1\<\/span>/g' \
    -e 's/(not offered \(OK\))/\<span class="ok">\1\<\/span>/g' \
    -e 's/(offered \(OK\))/\<span class="ok">\1\<\/span>/g' \
    -e 's/(potentially NOT ok)/\<span class="warn">\1\<\/span>/g' \
    -e 's/(potentially VULNERABLE)/\<span class="bad">\1\<\/span>/g' \
    -e 's/(\bVULNERABLE\b)/\<span class="bad">\1\<\/span>/g'
  )"

  {
    echo "<div class=\"domain\">"
    echo "<div class=\"domain-header\" onclick=\"toggle('$DOMAIN_ID')\">$url <span class=\"$RISK_CLASS\">[$RISK_LABEL]</span></div>"
    echo "<div class=\"domain-content\" id=\"$DOMAIN_ID\">"
    echo "$HTML_BLOCK"
    echo "</div></div>"
  } >> "$REPORT_FILE"

  rm -f "$TLS_TMP"
done < "$HTTPX_OUT"

rm -f "$HTTPX_OUT"

cat >> "$REPORT_FILE" <<'EOF'
</div></body></html>
EOF

echo -e "\n${GREEN}✔ Scan complete${NC}"
echo -e "${GREEN}✔ HTML report saved: $REPORT_FILE${NC}"
