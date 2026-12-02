#!/usr/bin/env bash
# Security scan of one checkout: Betterleaks (secrets), Trivy fs (vuln + misconfig),
# Trivy image (per Dockerfile), OSV-Scanner (dependencies), Opengrep (SAST).
# Same script in GitHub Actions (reusable workflow) and locally (scan-private.sh).
#
# Usage: scan.sh <target-dir> <out-dir>
# Env:   SCAN_IMAGES=1|0   build + scan Dockerfiles (default 1)
#        SCAN_CACHE=<dir>  cache for the opengrep rules (default ~/.cache/security-scan)
#        TRIVY_SERVER, TRIVY_SERVER_TOKEN  Trivy client mode (default: read from TRIVY_ENV_FILE,
#                          ~/.local/state/cyber-security/containers/.env; absent = local DB)
# Writes one SARIF file per tool into <out-dir>/sarif/ plus summary.md and summary.tsv.
# Exit 75 when the memory brake or the scan lock of the MacBook gave up (scan-lock.sh, alarm sent).
# Exit 1 when a gate fails: any secret, any HIGH/CRITICAL fixable vulnerability or
# misconfiguration, any OSV advisory with CVSS >= 7, any Opengrep ERROR finding
# of a security rule outside the low-confidence audit rules.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools.env
. "$here/tools.env"
target=$(cd "${1:?usage: scan.sh <target-dir> <out-dir>}" && pwd)
out=${2:?usage: scan.sh <target-dir> <out-dir>}
mkdir -p "$out/sarif"; out=$(cd "$out" && pwd)
# On the MacBook one scan at a time and only with enough free memory (MS-4030, scan-lock.sh).
# shellcheck source=scan-lock.sh
. "$here/scan-lock.sh"
scan_guard "scan.sh ${target##*/}" || exit $?
cache=${SCAN_CACHE:-$HOME/.cache/security-scan}
failed=0
# relative paths in every report (needed for SARIF upload); a target removed while scan_guard
# waited must stop here, otherwise every tool scans the caller's directory (MS-3058)
cd "$target" || { echo "event=target_gone target=$target" >&2; exit 2; }
: > "$out/summary.tsv"

sarif_count() { jq '[.runs[]?.results[]?] | length' "$1" 2>/dev/null || echo "?"; }
record() { # tool findings gate(pass|FAIL|skip) note
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >> "$out/summary.tsv"
  [ "$3" = FAIL ] && failed=1
  return 0
}

# --- Syft: CycloneDX SBOM of the repo (Dependency-Track, card 3.4); never gates ---
mkdir -p "$out/sbom"
if syft "dir:." -q --exclude './**/node_modules/**' --exclude './.git/**' \
     -o "cyclonedx-json=$out/sbom/sbom.cdx.json" >"$out/syft.log" 2>&1; then
  record syft "$(jq '.components | length' "$out/sbom/sbom.cdx.json" 2>/dev/null || echo "?")" pass "SBOM components"
else
  record syft "?" skip "error, see syft.log"
fi

# --- Betterleaks: full history when available, working tree otherwise ------------
if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = false ]; then mode=git; else mode=dir; fi
betterleaks "$mode" . --no-banner --redact --exit-code 3 \
  -f sarif -r "$out/sarif/betterleaks.sarif" >"$out/betterleaks.log" 2>&1
rc=$?
n=$(sarif_count "$out/sarif/betterleaks.sarif")
case $rc in 0) record betterleaks "$n" pass "$mode" ;; 3) record betterleaks "$n" FAIL "$mode" ;; *) record betterleaks "?" FAIL "error rc=$rc, see betterleaks.log" ;; esac

# --- Trivy client mode on the MacBook: the vuln DB (1.6 GB) stays on sec-hub (MS-3070) ---------
# TRIVY_SERVER/TRIVY_SERVER_TOKEN from the env, else from the .env that
# scans/containers/install-secrets.sh macbook writes. Trivy reads TRIVY_SERVER as --server.
# Without a server (GitHub Actions) Trivy keeps its local DB.
trivy_env=${TRIVY_ENV_FILE:-$HOME/.local/state/cyber-security/containers/.env}
if [ -z "${TRIVY_SERVER:-}" ] && [ -r "$trivy_env" ]; then
  TRIVY_SERVER=$(sed -n 's/^TRIVY_SERVER=//p' "$trivy_env" | tail -1)
  TRIVY_SERVER_TOKEN=$(sed -n 's/^TRIVY_SERVER_TOKEN=//p' "$trivy_env" | tail -1)
fi
if [ -n "${TRIVY_SERVER:-}" ]; then
  export TRIVY_SERVER TRIVY_TOKEN="${TRIVY_SERVER_TOKEN:-${TRIVY_TOKEN:-}}" TRIVY_TOKEN_HEADER=Trivy-Token
else
  unset TRIVY_SERVER
fi

# --- Trivy fs: dependency vulnerabilities and IaC/config misconfigurations --------
trivy fs . --quiet --scanners vuln,misconfig --severity HIGH,CRITICAL --ignore-unfixed \
  --skip-dirs node_modules --skip-dirs .git --exit-code 3 \
  --format sarif --output "$out/sarif/trivy-fs.sarif" >"$out/trivy-fs.log" 2>&1
rc=$?
n=$(sarif_count "$out/sarif/trivy-fs.sarif")
case $rc in 0) record trivy-fs "$n" pass ;; 3) record trivy-fs "$n" FAIL ;; *) record trivy-fs "?" FAIL "error rc=$rc, see trivy-fs.log" ;; esac

# --- Trivy image: build each Dockerfile, scan the image ---------------------------
dockerfiles=$(find . -path ./node_modules -prune -o -path ./.git -prune -o \
  -type f \( -name Dockerfile -o -name '*.Dockerfile' -o -name 'Dockerfile.*' \) -print 2>/dev/null | sort)
if [ -z "$dockerfiles" ]; then
  record trivy-image 0 skip "no Dockerfile"
elif [ "${SCAN_IMAGES:-1}" != 1 ] || ! docker info >/dev/null 2>&1; then
  record trivy-image "?" skip "image scan disabled or docker unavailable"
else
  i=0
  while IFS= read -r df; do
    i=$((i + 1)); tag="security-scan-local:$i"; ctx=$(dirname "$df")
    if ! docker build -q -f "$df" -t "$tag" "$ctx" >"$out/trivy-image-$i.build.log" 2>&1; then
      record "trivy-image $df" "?" skip "docker build failed, see trivy-image-$i.build.log"
      continue
    fi
    trivy image "$tag" --quiet --severity HIGH,CRITICAL --ignore-unfixed --exit-code 3 \
      --format sarif --output "$out/sarif/trivy-image-$i.sarif" >"$out/trivy-image-$i.log" 2>&1
    rc=$?
    n=$(sarif_count "$out/sarif/trivy-image-$i.sarif")
    case $rc in 0) record "trivy-image $df" "$n" pass ;; 3) record "trivy-image $df" "$n" FAIL ;; *) record "trivy-image $df" "?" FAIL "error rc=$rc" ;; esac
    docker image rm -f "$tag" >/dev/null 2>&1
  done <<< "$dockerfiles"
fi

# --- OSV-Scanner: advisories for every lockfile; gate on CVSS >= 7 ---------------
osv-scanner scan source -r . --format json --output "$out/osv.json" >"$out/osv.log" 2>&1
rc=$?
osv-scanner scan source -r . --format sarif --output "$out/sarif/osv.sarif" >>"$out/osv.log" 2>&1
case $rc in
  0|1)
    total=$(jq '[.results[]?.packages[]?.groups[]?] | length' "$out/osv.json")
    high=$(jq '[.results[]?.packages[]?.groups[]? | (.max_severity // "" | tonumber? // 0) | select(. >= 7)] | length' "$out/osv.json")
    if [ "$high" -gt 0 ]; then record osv-scanner "$total" FAIL "$high with CVSS>=7"; else record osv-scanner "$total" pass "none with CVSS>=7"; fi ;;
  128) record osv-scanner 0 skip "no lockfiles" ;;
  *) record osv-scanner "?" FAIL "error rc=$rc, see osv.log" ;;
esac

# --- Opengrep: SAST with the pinned community rules; gate on ERROR severity -------
rules="$cache/opengrep-rules-$OPENGREP_RULES_SHA"
if [ ! -d "$rules/.git" ]; then
  rm -rf "$rules"; mkdir -p "$rules"
  git -C "$rules" init -q && git -C "$rules" remote add origin https://github.com/opengrep/opengrep-rules.git \
    && git -C "$rules" fetch -q --depth 1 origin "$OPENGREP_RULES_SHA" && git -C "$rules" checkout -q FETCH_HEAD
fi
cfg=(); for d in $OPENGREP_RULE_DIRS; do [ -d "$rules/$d" ] && cfg+=(--config "$rules/$d"); done
opengrep scan "${cfg[@]}" --quiet --exclude node_modules --exclude vendor --exclude dist \
  --sarif-output "$out/sarif/opengrep.sarif" --json-output "$out/opengrep.json" . >"$out/opengrep.log" 2>&1
rc=$?
# Rules with documented noise (tools.env, scans/README.md): excluded ones dropped, MEDIUM ones
# lowered to warning (DefectDojo: Medium), so neither reaches the gate.
# shellcheck disable=SC2086 # the lists are split on purpose
og_lists=(--argjson drop "$(jq -nc '$ARGS.positional' --args ${OPENGREP_EXCLUDE_RULES:-})"
          --argjson low "$(jq -nc '$ARGS.positional' --args ${OPENGREP_MEDIUM_RULES:-})")
og_hit='def hit($l): . as $id | any($l[]; . as $r | $id == $r or ($id | endswith("." + $r)));'
if [ -s "$out/opengrep.json" ]; then
  jq "${og_lists[@]}" "$og_hit"' .results |= map(select(.check_id | hit($drop) | not)
    | if (.check_id | hit($low)) then .extra.severity = "WARNING" else . end)' \
    "$out/opengrep.json" > "$out/opengrep.json.tmp" && mv "$out/opengrep.json.tmp" "$out/opengrep.json"
fi
if [ -s "$out/sarif/opengrep.sarif" ]; then
  jq "${og_lists[@]}" "$og_hit"' .runs[]? |= (.results |= ((. // []) | map(select(.ruleId | hit($drop) | not)
      | if (.ruleId | hit($low)) then .level = "warning" else . end))
    | .tool.driver.rules |= (if . then map(if (.id | hit($low)) then .defaultConfiguration.level = "warning" else . end) else . end))' \
    "$out/sarif/opengrep.sarif" > "$out/sarif/opengrep.sarif.tmp" && mv "$out/sarif/opengrep.sarif.tmp" "$out/sarif/opengrep.sarif"
fi
if [ -s "$out/opengrep.json" ]; then
  total=$(jq '.results | length' "$out/opengrep.json")
  # gate on security rules only; audit rules are low-confidence hints and
  # correctness/best-practice rules are code quality, both reported, never gating.
  # With --sarif-output, findings suppressed by `# nosemgrep` stay in the JSON with is_ignored=true.
  errs=$(jq '[.results[] | select(.extra.severity == "ERROR" and .extra.metadata.category == "security"
    and (.check_id | contains(".audit.") | not) and (.extra.is_ignored != true))] | length' "$out/opengrep.json")
  if [ "$errs" -gt 0 ]; then record opengrep "$total" FAIL "$errs security ERROR"; else record opengrep "$total" pass "no security ERROR"; fi
else
  record opengrep "?" FAIL "error rc=$rc, see opengrep.log"
fi

{
  echo "| Tool | Findings | Gate | Note |"
  echo "| --- | --- | --- | --- |"
  awk -F'\t' '{printf "| %s | %s | %s | %s |\n", $1, $2, $3, $4}' "$out/summary.tsv"
} > "$out/summary.md"
cat "$out/summary.md"
exit $failed
