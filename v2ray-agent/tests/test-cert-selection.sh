#!/usr/bin/env bash
# Isolated regression tests: extracts functions, never executes installer top-level.
set -eo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
INSTALLER=${1:-"${SCRIPT_DIR}/patched-install.sh"}
[[ -s "${INSTALLER}" ]] || { printf 'Missing patched installer: %s\n' "${INSTALLER}" >&2; exit 1; }
INSTALLER=$(cd -- "$(dirname -- "${INSTALLER}")" && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "${INSTALLER}")")
command -v openssl >/dev/null || { printf 'OpenSSL is required.\n' >&2; exit 1; }

# Relative fixture paths avoid MSYS absolute-parent probes outside the sandbox.
cd -- "${SCRIPT_DIR}"
TEST_ROOT=$(mktemp -d cert-fixtures.XXXXXX)
TEST_CASE_COUNT=0
TEST_ASSERT_COUNT=0
TEST_SKIP_COUNT=0

cleanup() {
    local result=$? resolved
    if ((result != 0)); then
        printf 'Fixture files retained after failure: %s/%s\n' "${SCRIPT_DIR}" "${TEST_ROOT}" >&2
        return
    fi
    # Check the final absolute path before recursive deletion; use this shell only.
    resolved=$(cd -- "${TEST_ROOT}" && pwd -P) || return 1
    if [[ "${resolved}" == "${SCRIPT_DIR}"/cert-fixtures.* && "${resolved}" != "${SCRIPT_DIR}" ]]; then
        rm -rf -- "${TEST_ROOT}"
    else
        printf 'Refusing cleanup outside fixture directory: %s\n' "${resolved}" >&2
        return 1
    fi
}
trap cleanup EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
assert_equal() {
    TEST_ASSERT_COUNT=$((TEST_ASSERT_COUNT + 1))
    [[ "$1" == "$2" ]] || fail "$3; expected [$2], got [$1]"
}
assert_accepts() {
    TEST_ASSERT_COUNT=$((TEST_ASSERT_COUNT + 1))
    tlsCertificateMatchesDomain "$1" "$2" "$3" || fail "Certificate must cover $3"
}
assert_rejects() {
    TEST_ASSERT_COUNT=$((TEST_ASSERT_COUNT + 1))
    if tlsCertificateMatchesDomain "$1" "$2" "$3"; then
        fail "Certificate must reject $3"
    fi
}

extract_function() {
    awk -v functionName="$1" '
        $0 ~ "^" functionName "\\(\\)[[:space:]]*\\{" { copying=1 }
        copying { print }
        copying && $0 == "}" { found=1; exit }
        END { if (!found) exit 1 }
    ' "${INSTALLER}"
}

# Keep HOME untouched. Redirect only the extracted functions filesystem roots.
for functionName in tlsCertificateMatchesDomain readAcmeTLS renewalTLS; do
    functionText=$(extract_function "${functionName}") || fail "Missing function ${functionName}"
    functionText=$(printf '%s\n' "${functionText}" | sed \
        -e 's|\$HOME|$TEST_ACME_HOME|g' \
        -e 's|${HOME}|${TEST_ACME_HOME}|g' \
        -e 's|/etc/v2ray-agent/tls|${TEST_TLS_DIR}|g')
    eval "${functionText}"
done

echoContent() { :; }
handleNginx() { fail "Unexpected service action: handleNginx $*"; }
handleXray() { fail "Unexpected service action: handleXray $*"; }
handleSingBox() { fail "Unexpected service action: handleSingBox $*"; }
reloadCore() { fail "Unexpected core reload"; }
sudo() { fail "Unexpected external command: sudo $*"; }

new_case() {
    TEST_CASE_COUNT=$((TEST_CASE_COUNT + 1))
    printf 'CASE %02d: %s\n' "${TEST_CASE_COUNT}" "$1"
    TEST_ACME_HOME="${TEST_ROOT}/case-${TEST_CASE_COUNT}/acme-home"
    TEST_TLS_DIR="${TEST_ROOT}/case-${TEST_CASE_COUNT}/installed-tls"
    mkdir -p -- "${TEST_ACME_HOME}/.acme.sh" "${TEST_TLS_DIR}"
    domain=''
    currentHost=''
    dnsTLSDomain=''
    installedDNSAPIStatus=''
    acmeTLSCertName=''
    acmeTLSCertPath=''
    currentInstallProtocolType=''
    sslRenewalThresholdDays=1
    coreInstallType=1
}

make_record() {
    local name=$1 sans=$2 recordDir config
    recordDir="${TEST_ACME_HOME}/.acme.sh/${name}_ecc"
    mkdir -p -- "${recordDir}"
    config="${recordDir}/fixture-openssl.cnf"
    {
        printf '[req]\nprompt = no\ndistinguished_name = fixture_dn\n'
        [[ -z "${sans}" ]] || printf 'x509_extensions = fixture_extensions\n'
        printf '[fixture_dn]\nCN = %s\n' "${name}"
        if [[ -n "${sans}" ]]; then
            printf '[fixture_extensions]\nsubjectAltName = %s\n' "${sans}"
        fi
    } >"${config}"
    if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 7 -config "${config}" \
        -keyout "${recordDir}/${name}.key" -out "${recordDir}/${name}.cer" \
        >"${recordDir}/fixture-openssl.log" 2>&1; then
        cat -- "${recordDir}/fixture-openssl.log" >&2
        fail "Could not generate certificate fixture ${name}"
    fi
    cp -- "${recordDir}/${name}.cer" "${recordDir}/fullchain.cer"
    printf "Le_Domain='%s'\n" "${name}" >"${recordDir}/${name}.conf"
}

assert_no_selection() {
    assert_equal "${acmeTLSCertName}" '' "$1: no certificate name selected"
    assert_equal "${acmeTLSCertPath}" '' "$1: no certificate path selected"
    assert_equal "${installedDNSAPIStatus}" '' "$1: no reused certificate flag"
}

new_case 'Server reproduction: sibling certificates do not cover new requested host'
for sibling in sibling-a.example.test sibling-b.example.test node-alt.example.test; do
    make_record "${sibling}" "DNS:${sibling}"
done
domain='node.example.test'
readAcmeTLS "${domain}"
assert_no_selection 'Sibling-only records'
assert_equal "${domain}" 'node.example.test' 'Requested domain remains intact'

new_case 'Apex ACME primary name with wildcard SAN selects the actual primary name'
make_record 'example.test' 'DNS:example.test,DNS:*.example.test'
readAcmeTLS 'node.example.test'
assert_equal "${acmeTLSCertName}" 'example.test' 'Apex primary name must be retained'
assert_equal "${acmeTLSCertPath}" "${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.cer" 'Selected apex certificate path'
assert_accepts "${acmeTLSCertPath}" "${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.key" 'node.example.test'

new_case 'Literal wildcard ACME primary name remains literal'
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        TEST_SKIP_COUNT=$((TEST_SKIP_COUNT + 1))
        printf 'SKIP: Windows OpenSSL cannot open literal wildcard filenames; run on Linux for this case.\n'
        ;;
    *)
        make_record '*.example.test' 'DNS:*.example.test'
        readAcmeTLS 'node.example.test'
        assert_equal "${acmeTLSCertName}" '*.example.test' 'Literal wildcard primary name'
        assert_equal "${acmeTLSCertPath}" "${TEST_ACME_HOME}/.acme.sh/*.example.test_ecc/*.example.test.cer" 'Literal wildcard certificate path'
        ;;
esac

new_case 'Exact certificate is preferred over an otherwise usable wildcard'
make_record 'example.test' 'DNS:example.test,DNS:*.example.test'
make_record 'node.example.test' 'DNS:node.example.test'
readAcmeTLS 'node.example.test'
assert_equal "${acmeTLSCertName}" 'node.example.test' 'Exact ACME record takes precedence'

new_case 'Mismatched certificate key is rejected'
make_record 'node.example.test' 'DNS:node.example.test'
make_record 'unrelated.example.net' 'DNS:unrelated.example.net'
cp -- "${TEST_ACME_HOME}/.acme.sh/unrelated.example.net_ecc/unrelated.example.net.key" \
    "${TEST_ACME_HOME}/.acme.sh/node.example.test_ecc/node.example.test.key"
assert_rejects "${TEST_ACME_HOME}/.acme.sh/node.example.test_ecc/node.example.test.cer" \
    "${TEST_ACME_HOME}/.acme.sh/node.example.test_ecc/node.example.test.key" 'node.example.test'
readAcmeTLS 'node.example.test'
assert_no_selection 'Mismatched private key'

new_case 'Wildcard matches one label, never apex or nested host'
make_record 'example.test' 'DNS:*.example.test'
wildcardCert="${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.cer"
wildcardKey="${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.key"
assert_accepts "${wildcardCert}" "${wildcardKey}" 'node.example.test'
assert_rejects "${wildcardCert}" "${wildcardKey}" 'example.test'
assert_rejects "${wildcardCert}" "${wildcardKey}" 'a.node.example.test'
readAcmeTLS 'example.test'
assert_no_selection 'Wildcard cannot cover apex'
readAcmeTLS 'a.node.example.test'
assert_no_selection 'Wildcard cannot cover nested host'

new_case 'Explicit requested hostname overrides existing global domain/currentHost'
make_record 'example.test' 'DNS:*.example.test'
make_record 'old.example.net' 'DNS:old.example.net'
domain='old.example.net'
currentHost='old.example.net'
readAcmeTLS 'node.example.test'
assert_equal "${acmeTLSCertName}" 'example.test' 'Explicit new hostname wins'
assert_equal "${domain}" 'old.example.net' 'Lookup does not rewrite caller domain'
assert_equal "${currentHost}" 'old.example.net' 'Lookup does not rewrite currentHost'

new_case 'ACME metadata must agree with record primary name'
make_record 'example.test' 'DNS:*.example.test'
printf "Le_Domain='different.example.net'\n" >"${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.conf"
readAcmeTLS 'node.example.test'
assert_no_selection 'Mismatched Le_Domain'

new_case 'A certificate with no ACME record metadata is not an ACME selection'
make_record 'example.test' 'DNS:*.example.test'
mv -- "${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.conf" \
    "${TEST_ACME_HOME}/.acme.sh/example.test_ecc/fixture-disabled.conf"
readAcmeTLS 'node.example.test'
assert_no_selection 'Missing record metadata'

new_case 'Missing private key and malformed certificate are rejected'
make_record 'node.example.test' 'DNS:node.example.test'
mv -- "${TEST_ACME_HOME}/.acme.sh/node.example.test_ecc/node.example.test.key" \
    "${TEST_ACME_HOME}/.acme.sh/node.example.test_ecc/fixture-disabled.key"
readAcmeTLS 'node.example.test'
assert_no_selection 'Missing private key'
make_record 'example.test' 'DNS:*.example.test'
printf 'invalid certificate fixture\n' >"${TEST_ACME_HOME}/.acme.sh/example.test_ecc/example.test.cer"
readAcmeTLS 'node.example.test'
assert_no_selection 'Malformed certificate'

new_case 'CN alone is insufficient; a covering DNS SAN is required'
make_record 'node.example.test' ''
readAcmeTLS 'node.example.test'
assert_no_selection 'CN-only certificate'

new_case 'Similar domain suffix is not a wildcard match'
make_record 'fooexample.test' 'DNS:*.fooexample.test'
readAcmeTLS 'node.example.test'
assert_no_selection 'Suffix collision'

new_case 'Explicit renewal preserves caller certificate-selection state'
make_record 'example.test' 'DNS:example.test,DNS:*.example.test'
make_record 'old.example.net' 'DNS:old.example.net'
domain='node.example.test'
currentHost='old.example.net'
test_renewal_isolation() {
    local tlsDomain='node.example.test'
    local dnsTLSDomain='caller-zone.example'
    local installedDNSAPIStatus='caller-status'
    local acmeTLSCertName='caller-cert-name'
    local acmeTLSCertPath='caller-cert-path'
    renewalTLS '' "${tlsDomain}"
    assert_equal "${tlsDomain}" 'node.example.test' 'Renewal preserves requested hostname'
    assert_equal "${dnsTLSDomain}" 'caller-zone.example' 'Renewal isolates DNS selection zone'
    assert_equal "${installedDNSAPIStatus}" 'caller-status' 'Renewal isolates selection status'
    assert_equal "${acmeTLSCertName}" 'caller-cert-name' 'Renewal isolates ACME primary name'
    assert_equal "${acmeTLSCertPath}" 'caller-cert-path' 'Renewal isolates ACME certificate path'
}
test_renewal_isolation
assert_equal "${domain}" 'node.example.test' 'Renewal preserves global requested domain'
assert_equal "${currentHost}" 'old.example.net' 'Renewal preserves installed hostname'

printf 'PASS: %s cases, %s assertions, %s skipped. No installer top-level or service commands executed.\n' \
    "${TEST_CASE_COUNT}" "${TEST_ASSERT_COUNT}" "${TEST_SKIP_COUNT}"
