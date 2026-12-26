#!/bin/bash
set -euo pipefail

DEFAULT_IMAGE_TAG="v2.13.1"
SKIP_IP_LOOKUP="${SKIP_IP_LOOKUP:-0}"

# Enhanced Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
PURPLE='\033[0;35m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m' # No Color

print_header() {
    printf '\n%b:: %b%s %b::%b\n' "${BOLD}${PURPLE}" "${CYAN}" "$1" "${PURPLE}" "${NC}"
}
print_success() {
    printf '%b✔ %s%b\n' "${GREEN}" "$1" "${NC}"
}
print_info() {
    printf '%bℹ %s%b\n' "${BLUE}" "$1" "${NC}"
}
print_warn() {
    printf '%b⚠ %s%b\n' "${YELLOW}" "$1" "${NC}"
}
print_error() {
    printf '%b✖ %s%b\n' "${RED}" "$1" "${NC}"
}

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        print_error "Root privileges are required for '$*', but 'sudo' is not installed."
        exit 1
    fi
}

for arg in "$@"; do
    case "$arg" in
        --offline)
            SKIP_IP_LOOKUP=1
            ;;
        -h|--help)
            echo "Usage: $0 [--offline]"
            echo "  --offline   Skip outbound public IP lookup (api.ipify.org); same as SKIP_IP_LOOKUP=1"
            exit 0
            ;;
        *)
            print_warn "Ignoring unrecognized argument: $arg"
            ;;
    esac
done

# Interactive prompt helpers (safe with bash <(curl ...))
prompt_input() {
    local __var="$1"
    local __prompt="$2"
    local __default="${3:-}"
    local __val=""
    if [ -t 0 ]; then
        read -r -p "$__prompt" __val || true
    elif [ -r /dev/tty ]; then
        read -r -p "$__prompt" __val < /dev/tty || true
    fi
    if [ -z "$__val" ]; then
        __val="$__default"
    fi
    printf -v "$__var" '%s' "$__val"
}

prompt_secret() {
    local __var="$1"
    local __prompt="$2"
    local __val=""
    if [ -t 0 ]; then
        read -r -s -p "$__prompt" __val || true
        echo "" >&2
    elif [ -r /dev/tty ]; then
        read -r -s -p "$__prompt" __val < /dev/tty || true
        echo "" >&2
    fi
    printf -v "$__var" '%s' "$__val"
}

# Canonical non-zero decimal UID/GID validator in [1, 2147483647]
normalize_id() {
    local name="${1:-ID}"
    local val="${2:-}"
    case "$val" in
        ''|0*|*[!0-9]*|???????????*)
            print_warn "Invalid ${name}='${val}' (must be integer 1..2147483647 without leading zeros); falling back to 1000." >&2
            printf '1000'
            return 0
            ;;
    esac
    if (( 10#$val < 1 || 10#$val > 2147483647 )); then
        print_warn "Invalid ${name}='${val}' (out of range 1..2147483647); falling back to 1000." >&2
        printf '1000'
        return 0
    fi
    printf '%s' "$val"
}

# Host file owner UID/GID for cloned repo, .env, and management TUI HOST_UID/HOST_GID.
# When executed directly as root WITHOUT sudo (SUDO_UID) or explicit PUID/PGID,
# return 0:0 so root's 0600 .env master keys and repo files are NEVER handed to an arbitrary local UID 1000.
detect_host_owner_uid() {
    if [ "$(id -u)" != "0" ]; then
        id -u
    elif [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != "0" ]; then
        normalize_id "SUDO_UID" "$SUDO_UID"
    else
        printf '0'
    fi
}

detect_host_owner_gid() {
    if [ "$(id -u)" != "0" ]; then
        id -g
    elif [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != "0" ]; then
        if [ -n "${SUDO_GID:-}" ] && [ "${SUDO_GID}" != "0" ]; then
            normalize_id "SUDO_GID" "$SUDO_GID"
        else
            normalize_id "SUDO_UID" "$SUDO_UID"
        fi
    else
        printf '0'
    fi
}

# Non-root container runtime UID/GID for ./backend/storage and .env PUID/PGID (always 1..2147483647, default 1000).
detect_storage_puid() {
    local raw=""
    if [ -n "${PUID:-}" ]; then
        raw="$PUID"
    elif [ "$(id -u)" != "0" ]; then
        raw="$(id -u)"
    elif [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != "0" ]; then
        raw="$SUDO_UID"
    else
        raw="1000"
    fi
    normalize_id "PUID" "$raw"
}

detect_storage_pgid() {
    local raw=""
    if [ -n "${PGID:-}" ]; then
        raw="$PGID"
    elif [ "$(id -u)" != "0" ]; then
        raw="$(id -g)"
    elif [ -n "${SUDO_GID:-}" ] && [ "${SUDO_GID}" != "0" ]; then
        raw="$SUDO_GID"
    elif [ -n "${PUID:-}" ] && [ "$PUID" != "0" ]; then
        raw="$PUID"
    else
        raw="1000"
    fi
    normalize_id "PGID" "$raw"
}

is_valid_ipv4() {
    local ip="$1"
    if [[ ! "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        return 1
    fi
    local o
    for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
        if [[ "$o" =~ ^0[0-9]+$ ]] || (( 10#$o > 255 )); then
            return 1
        fi
    done
    return 0
}

is_valid_ipv6() {
    local ip="$1"
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
    [[ "$ip" == *:::* ]] && return 1
    local without_double="${ip/::/}"
    [[ "$without_double" == *::* ]] && return 1
    if [[ "$ip" == :* && "$ip" != ::* ]] || [[ "$ip" == *: && "$ip" != *:: ]]; then
        return 1
    fi
    local has_double=0
    if [[ "$ip" == *::* ]]; then
        has_double=1
    fi
    local IFS=':'
    local parts=()
    read -r -a parts <<< "$ip"
    local count=0
    local p
    for p in "${parts[@]}"; do
        if [ -z "$p" ]; then
            continue
        fi
        if [[ ! "$p" =~ ^[0-9A-Fa-f]{1,4}$ ]]; then
            return 1
        fi
        count=$((count + 1))
    done
    if [ "$has_double" -eq 1 ]; then
        (( count <= 7 )) || return 1
    else
        (( count == 8 )) || return 1
    fi
    return 0
}

format_host_for_url() {
    local host="$1"
    if is_valid_ipv6 "$host"; then
        printf '[%s]' "$host"
    else
        printf '%s' "$host"
    fi
}

# Strict RFC 1123 hostname validation (rejects whitespace, commas, braces, #, quotes, ports, paths)
is_valid_domain() {
    local domain="$1"
    local len="${#domain}"
    if (( len < 1 || len > 253 )); then
        return 1
    fi
    [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

# Validate optional S3 endpoint URL (matches management/main.go validateS3Endpoint)
is_valid_s3_endpoint() {
    local raw="$1"
    [ -z "$raw" ] && return 0
    local upper="${raw^^}"
    if [[ "$raw" == *"<"* || "$raw" == *">"* || "$upper" == *"ACCOUNT_ID"* ]]; then
        return 1
    fi
    if [[ "$raw" =~ [[:space:]] ]] || [[ "$raw" == *"?"* ]] || [[ "$raw" == *"#"* ]]; then
        return 1
    fi
    local rest=""
    if [[ "$raw" =~ ^[Hh][Tt][Tt][Pp][Ss]?://(.+)$ ]]; then
        rest="${BASH_REMATCH[1]}"
    else
        return 1
    fi
    local authority="${rest%%/*}"
    if [ -z "$authority" ] || [[ "$authority" == *"@"* ]]; then
        return 1
    fi
    # Reject empty host (e.g. https://:9000)
    local host="${authority%:*}"
    if [[ "$authority" == "["*"]"* ]]; then
        host="${authority%%]*}"
        host="${host#[}"
    fi
    [ -n "$host" ]
}

# Validate S3 bucket name (matches management/main.go validateS3Bucket)
is_valid_s3_bucket() {
    local raw="$1"
    local len="${#raw}"
    local upper="${raw^^}"
    if (( len < 3 || len > 63 )); then
        return 1
    fi
    if [[ "$raw" == *"<"* || "$raw" == *">"* || "$upper" == *"ACCOUNT_ID"* || "$raw" == *".."* ]]; then
        return 1
    fi
    [[ "$raw" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]]
}

# Pure-bash entropy helper: returns 0 iff input contains at least $2 distinct characters.
has_min_distinct_chars() {
    local s="$1"
    local min="${2:-4}"
    local seen="" i len="${#s}" ch count=0
    for (( i = 0; i < len; i++ )); do
        ch="${s:i:1}"
        if [[ "$seen" != *"$ch"* ]]; then
            seen+="$ch"
            count=$((count + 1))
            if (( count >= min )); then
                return 0
            fi
        fi
    done
    return 1
}

# Pure-bash decoded-byte entropy check for a 64-char hex key:
# rejects all-zero keys and requires >= 4 distinct byte values (matches backend & management).
has_min_distinct_hex_bytes() {
    local hex="${1,,}"
    local seen=":" i byte count=0 non_zero=0
    if [ "${#hex}" -ne 64 ]; then
        return 1
    fi
    for (( i = 0; i < 64; i += 2 )); do
        byte="${hex:i:2}"
        if [ "$byte" != "00" ]; then
            non_zero=1
        fi
        if [[ "$seen" != *":${byte}:"* ]]; then
            seen+="${byte}:"
            count=$((count + 1))
        fi
    done
    (( non_zero == 1 && count >= 4 ))
}

# Validate JWT_SECRET (>= 32 chars, no weak placeholders, >= 4 distinct chars; matches backend & management)
is_valid_jwt_secret() {
    local secret="$1"
    secret="${secret#"${secret%%[![:space:]]*}"}"
    secret="${secret%"${secret##*[![:space:]]}"}"
    local lower="${secret,,}"
    if [ "${#secret}" -lt 32 ] || [[ "$lower" == *change-this* ]] || [[ "$lower" == *must_change* ]] || [ "$lower" = "your-secret-key" ]; then
        return 1
    fi
    has_min_distinct_chars "$secret" 4
}

# Validate 256-bit ENCRYPTION_KEY (64 hex chars or 32-byte base64, rejecting weak defaults, all-zero, & low-entropy keys)
is_valid_encryption_key() {
    local key="$1"
    case "$key" in
        ''|'12345678901234567890123456789012'|'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6'|'0000000000000000000000000000000000000000000000000000000000000000'|'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='|'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
            return 1
            ;;
    esac
    if [[ "$key" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        has_min_distinct_hex_bytes "$key"
        return $?
    fi
    if [[ "$key" =~ ^[A-Za-z0-9+/]{43}=?$ ]]; then
        local padded="$key"
        if [ "${#padded}" -eq 43 ]; then
            padded="${padded}="
        fi
        if command -v base64 >/dev/null 2>&1 && command -v od >/dev/null 2>&1; then
            local decoded_hex=""
            decoded_hex="$(printf '%s' "$padded" | base64 -d 2>/dev/null | od -v -An -tx1 | tr -d '[:space:]')" || decoded_hex=""
            has_min_distinct_hex_bytes "$decoded_hex"
            return $?
        elif command -v base64 >/dev/null 2>&1; then
            local decoded_len=""
            decoded_len="$(printf '%s' "$padded" | base64 -d 2>/dev/null | wc -c | tr -d '[:space:]')" || decoded_len=""
            [ "$decoded_len" = "32" ] && has_min_distinct_chars "${key%=}" 4
            return $?
        fi
        has_min_distinct_chars "${key%=}" 4
        return $?
    fi
    return 1
}

# Non-executing .env key reader with Compose last-wins (tail -n1) & quote/comment unwrapping
read_env_val() {
    local file="$1"
    local key="$2"
    local line raw_val val
    line="$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "$file" 2>/dev/null | tail -n1 || true)"
    [ -n "$line" ] || return 0
    raw_val="${line#*=}"
    raw_val="${raw_val//$'\r'/}"
    val="${raw_val#"${raw_val%%[![:blank:]]*}"}"
    if [[ "$val" == \'* ]]; then
        local rest="${val#\'}"
        if [[ "$rest" == *\'* ]]; then
            # Single-quoted values are literal; drop closing quote and any trailing comment/whitespace
            printf '%s' "${rest%%\'*}"
            return 0
        fi
    elif [[ "$val" == \"* ]]; then
        # Double-quoted values respect backslash escapes and ignore trailing comments after closing quote
        local i=1 len="${#val}" out="" ch next closed=0
        while (( i < len )); do
            ch="${val:i:1}"
            if [ "$ch" = '\' ] && (( i + 1 < len )); then
                next="${val:i+1:1}"
                case "$next" in
                    '"'|'\'|'$') out+="$next" ;;
                    *) out+="\\${next}" ;;
                esac
                i=$((i + 2))
                continue
            fi
            if [ "$ch" = '"' ]; then
                closed=1
                break
            fi
            if [ "$ch" = '$' ] && (( i + 1 < len )) && [ "${val:i+1:1}" = '$' ]; then
                out+='$'
                i=$((i + 2))
                continue
            fi
            out+="$ch"
            i=$((i + 1))
        done
        if [ "$closed" -eq 1 ]; then
            printf '%s' "$out"
            return 0
        fi
    fi
    # Unquoted value: strip inline comment preceded by horizontal whitespace, then trim surrounding horizontal whitespace
    val="${raw_val%%[[:blank:]]#*}"
    val="${val#"${val%%[![:blank:]]*}"}"
    val="${val%"${val##*[![:blank:]]}"}"
    val="${val//\$\$/\$}"
    printf '%s' "$val"
}

# Cryptographically secure random generators
generate_jwt_secret() {
    if command -v openssl &> /dev/null; then
        openssl rand -base64 48 | tr -d '\n'
    else
        head -c 48 /dev/urandom | base64 | tr -d '\n'
    fi
}

# True 256-bit key: 32 raw bytes represented as 64 hex characters
generate_encryption_key() {
    if command -v openssl &> /dev/null; then
        openssl rand -hex 32 | tr -d '\n'
    else
        head -c 32 /dev/urandom | od -v -An -tx1 | tr -d ' \n'
    fi
}

# 32-char random hex password (safe for .env / Docker Compose interpolation)
generate_password() {
    if command -v openssl &> /dev/null; then
        openssl rand -hex 16 | tr -d '\n'
    else
        head -c 16 /dev/urandom | od -v -An -tx1 | tr -d ' \n'
    fi
}

detect_public_ip() {
    if [ "$SKIP_IP_LOOKUP" = "1" ] || [ "${SKIP_IP_LOOKUP,,}" = "true" ]; then
        printf 'localhost'
        return 0
    fi
    local ip=""
    if command -v curl &> /dev/null; then
        ip=$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
    elif command -v wget &> /dev/null; then
        ip=$(wget -qO- --timeout=5 https://api.ipify.org 2>/dev/null || true)
    fi
    ip="$(printf '%s' "$ip" | tr -d '[:space:]')"
    if ! is_valid_ipv4 "$ip" && ! is_valid_ipv6 "$ip"; then
        ip="localhost"
    fi
    printf '%s' "$ip"
}

write_env_kv() {
    local file="$1"
    local key="$2"
    local val="$3"
    local quote_re='[[:space:]#"'\''\\]'
    # Strip CR/LF to prevent env line injection; quote values containing whitespace,
    # '#', quotes, or backslashes, and escape '$' as '$$' for Docker Compose safety.
    val="${val//$'\r'/}"
    val="${val//$'\n'/}"
    if [[ "$val" =~ $quote_re ]]; then
        val="${val//\\/\\\\}"
        val="${val//\"/\\\"}"
        val="${val//\$/\$\$}"
        printf '%s="%s"\n' "$key" "$val" >> "$file"
    else
        val="${val//\$/\$\$}"
        printf '%s=%s\n' "$key" "$val" >> "$file"
    fi
}

# Atomically update or append a single KEY=VALUE entry in .env with chmod 600 (refuses symlinks).
upsert_env_kv() {
    local file="$1"
    local key="$2"
    local val="$3"
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        return 1
    fi
    (
        umask 077
        local tmp_env=""
        tmp_env="$(mktemp "${file}.tmp.XXXXXX")"
        trap 'rm -f "$tmp_env"' EXIT
        local line="" replaced=0
        local key_re="^[[:space:]]*(export[[:space:]]+)?${key}="
        while IFS= read -r line || [ -n "$line" ]; do
            if [[ "$line" =~ $key_re ]]; then
                if [ "$replaced" -eq 0 ]; then
                    write_env_kv "$tmp_env" "$key" "$val"
                    replaced=1
                fi
            else
                printf '%s\n' "$line" >> "$tmp_env"
            fi
        done < "$file"
        if [ "$replaced" -eq 0 ]; then
            write_env_kv "$tmp_env" "$key" "$val"
        fi
        chmod 600 "$tmp_env"
        if [ "$(id -u)" -eq 0 ] && { [ "${HOST_OP_UID:-0}" != "0" ] || [ "${HOST_OP_GID:-0}" != "0" ]; }; then
            chown "${HOST_OP_UID}:${HOST_OP_GID}" "$tmp_env"
        fi
        mv -f "$tmp_env" "$file"
        trap - EXIT
    )
}

# Download and strictly validate release image-digests.env without ever sourcing untrusted content.
# Sets PINNED_BACKEND_DIGEST, PINNED_FRONTEND_DIGEST, PINNED_AIO_DIGEST, PINNED_MGMT_DIGEST only if
# every single line matches ^(BACKEND|FRONTEND|AIO|MANAGEMENT)_IMAGE_DIGEST=@sha256:[0-9a-f]{64}$.
fetch_release_image_digests() {
    local url="$1"
    local tmp_digests=""
    tmp_digests="$(mktemp "${TMPDIR:-/tmp}/0x40-digests.XXXXXX")"
    local fetched=0
    if command -v curl >/dev/null 2>&1; then
        if curl -fsSL --connect-timeout 5 --max-time 10 --max-filesize 4096 "$url" -o "$tmp_digests" 2>/dev/null; then
            fetched=1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -qO "$tmp_digests" --timeout=10 "$url" 2>/dev/null; then
            fetched=1
        fi
    fi
    if [ "$fetched" -ne 1 ] || [ ! -s "$tmp_digests" ]; then
        rm -f "$tmp_digests"
        return 1
    fi
    local file_bytes=""
    file_bytes="$(wc -c < "$tmp_digests" | tr -d '[:space:]')"
    if [[ ! "$file_bytes" =~ ^[0-9]+$ ]] || (( file_bytes == 0 || file_bytes > 4096 )); then
        rm -f "$tmp_digests"
        return 1
    fi

    local b_dig="" f_dig="" a_dig="" m_dig=""
    local line="" valid_count=0
    local digest_line_re='^(BACKEND|FRONTEND|AIO|MANAGEMENT)_IMAGE_DIGEST=(@sha256:[0-9a-f]{64})$'
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        if [[ ! "$line" =~ $digest_line_re ]]; then
            rm -f "$tmp_digests"
            return 1
        fi
        case "${BASH_REMATCH[1]}" in
            BACKEND)    b_dig="${BASH_REMATCH[2]}" ;;
            FRONTEND)   f_dig="${BASH_REMATCH[2]}" ;;
            AIO)        a_dig="${BASH_REMATCH[2]}" ;;
            MANAGEMENT) m_dig="${BASH_REMATCH[2]}" ;;
        esac
        valid_count=$((valid_count + 1))
    done < "$tmp_digests"
    rm -f "$tmp_digests"

    if [ "$valid_count" -eq 0 ]; then
        return 1
    fi
    PINNED_BACKEND_DIGEST="$b_dig"
    PINNED_FRONTEND_DIGEST="$f_dig"
    PINNED_AIO_DIGEST="$a_dig"
    PINNED_MGMT_DIGEST="$m_dig"
    return 0
}

# Extract matching @sha256:<64-hex> digest from local Docker image RepoDigests.
extract_repo_digest() {
    local image_ref="$1"
    local repo_prefix="${image_ref%%@*}"
    repo_prefix="${repo_prefix%:*}"
    local line="" rd=""
    while IFS= read -r line; do
        if [[ "$line" == "${repo_prefix}@sha256:"* ]]; then
            rd="@${line#*@}"
            if [[ "$rd" =~ ^@sha256:[0-9a-f]{64}$ ]]; then
                printf '%s' "$rd"
                return 0
            fi
        fi
    done < <("${DOCKER_ARGS[@]}" image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image_ref" 2>/dev/null || true)
    return 1
}

# ASCII Logo
printf '%b\n' "${BOLD}${CYAN}
  __  _  _  ___   __         ___  __     __   _  _  ____
 /  \( \/ )/ _ \ /  \  ___  / __)(  )   /  \ / )( \(    \\
(  0 ))  ((__  ((  0 )(___)( (__ / (_/\(  O )) \/ ( ) D (
 \__/(_/\_) (__/ \__/       \___)\____/ \__/ \____/(____/

${NC}"
printf '%b=== 0x40 Cloud v2 Installer ===%b\n' "${BOLD}${CYAN}" "${NC}"

# 1. Check / Install Docker
print_header "Checking Prerequisites"
if ! command -v docker &> /dev/null; then
    print_warn "Docker is not installed."
    print_info "Recommended: install Docker Engine using your OS package manager:"
    echo "  https://docs.docker.com/engine/install/"
    echo ""
    if [ ! -t 0 ] && [ ! -r /dev/tty ]; then
        print_error "Non-interactive session detected; refusing to auto-execute remote get.docker.com script without confirmation."
        print_info "Install Docker manually and re-run this installer."
        exit 1
    fi
    INSTALL_DOCKER_CONFIRM=""
    prompt_input INSTALL_DOCKER_CONFIRM "Download and run the official Docker convenience script (https://get.docker.com)? [y/N]: " "N"
    if [ "${INSTALL_DOCKER_CONFIRM,,}" != "y" ] && [ "${INSTALL_DOCKER_CONFIRM,,}" != "yes" ]; then
        print_info "Aborted. Please install Docker via your OS package manager and re-run this installer."
        exit 1
    fi

    DOCKER_INSTALL_SCRIPT="$(mktemp "${TMPDIR:-/tmp}/0x40-get-docker.XXXXXX")"
    trap 'rm -f "$DOCKER_INSTALL_SCRIPT"' EXIT
    if command -v curl &> /dev/null; then
        curl -fsSL https://get.docker.com -o "$DOCKER_INSTALL_SCRIPT"
    elif command -v wget &> /dev/null; then
        wget -qO "$DOCKER_INSTALL_SCRIPT" https://get.docker.com
    else
        rm -f "$DOCKER_INSTALL_SCRIPT"
        print_error "Error: neither curl nor wget found. Cannot download Docker installer."
        exit 1
    fi
    sh "$DOCKER_INSTALL_SCRIPT"
    rm -f "$DOCKER_INSTALL_SCRIPT"
    trap - EXIT
    print_success "Docker installed successfully."

    if command -v systemctl &> /dev/null; then
        run_privileged systemctl start docker || true
        run_privileged systemctl enable docker || true
    fi
else
    print_success "Docker is already installed."
fi

# Check Docker permissions
DOCKER_CMD="docker"
DOCKER_ARGS=(docker)
if ! docker ps >/dev/null 2>&1; then
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo docker ps >/dev/null 2>&1; then
        print_warn "Docker commands require sudo. Switching to 'sudo docker'..."
        DOCKER_CMD="sudo docker"
        DOCKER_ARGS=(sudo docker)
    else
        print_error "Cannot connect to Docker daemon. Make sure Docker is running."
        exit 1
    fi
fi

# 2. Setup Repository
INSTALL_DIR="0x40-cloud"
REPO_URL="https://github.com/Dreamer0iQ/0x40-cloud.git"

print_header "Setting up Repository"
FRESH_CLONE=0
if [ -f "./docker-compose.yml" ] && [ -d "./management" ] && [ -f "./Caddyfile" ]; then
    print_info "Running inside existing 0x40-cloud directory."
else
    if ! command -v git >/dev/null 2>&1; then
        print_error "git is not installed. Please install git (e.g. 'sudo apt-get install -y git') and re-run this installer."
        exit 1
    fi
    if [ -d "$INSTALL_DIR" ]; then
        print_info "Directory $INSTALL_DIR already exists. Updating..."
        cd "$INSTALL_DIR" || exit 1
        if git fetch --tags origin; then
            if git rev-parse -q --verify "refs/tags/${DEFAULT_IMAGE_TAG}" >/dev/null 2>&1; then
                if git checkout -q "tags/${DEFAULT_IMAGE_TAG}"; then
                    print_success "Checked out release tag ${DEFAULT_IMAGE_TAG}."
                else
                    print_warn "Could not checkout ${DEFAULT_IMAGE_TAG}; continuing with local copy."
                fi
            else
                if git pull; then
                    print_success "Updated successfully."
                else
                    print_warn "git pull failed; continuing with local copy."
                fi
            fi
        else
            print_warn "git fetch failed; continuing with local copy."
        fi
    else
        print_info "Cloning repository..."
        git clone "$REPO_URL" "$INSTALL_DIR"
        FRESH_CLONE=1
        cd "$INSTALL_DIR" || exit 1
        if git rev-parse -q --verify "refs/tags/${DEFAULT_IMAGE_TAG}" >/dev/null 2>&1; then
            if git checkout -q "tags/${DEFAULT_IMAGE_TAG}"; then
                print_success "Cloned repository and checked out release tag ${DEFAULT_IMAGE_TAG}."
            else
                print_warn "Could not checkout ${DEFAULT_IMAGE_TAG}; using default branch."
            fi
        else
            print_warn "Release tag ${DEFAULT_IMAGE_TAG} not found yet; using default branch."
            print_success "Cloned successfully."
        fi
    fi
fi

# Detect host file owner (stays 0:0 for direct root unless invoked via sudo; never inherits container PUID/PGID)
# and non-root backend storage UID/GID (always 1..2147483647, default 1000:1000 for direct root).
HOST_OP_UID="$(detect_host_owner_uid)"
HOST_OP_GID="$(detect_host_owner_gid)"
DEFAULT_STORAGE_PUID="$(detect_storage_puid)"
DEFAULT_STORAGE_PGID="$(detect_storage_pgid)"

# Transfer ownership of a fresh clone only when invoked via sudo (non-root SUDO_UID/SUDO_GID)
if [ "$FRESH_CLONE" -eq 1 ] && [ "$(id -u)" -eq 0 ] && { [ "$HOST_OP_UID" != "0" ] || [ "$HOST_OP_GID" != "0" ]; }; then
    chown -Rh "${HOST_OP_UID}:${HOST_OP_GID}" . 2>/dev/null || print_warn "Could not transfer ownership of cloned directory to ${HOST_OP_UID}:${HOST_OP_GID}."
fi

# 3. Interactive Configuration & .env Creation
print_header "Configuration"

DOMAIN_CONFIGURED=":80"
PUBLIC_IP=""
ENV_CREATED=0
ENV_WARNINGS=0

if [ -L ".env" ]; then
    print_error "Refusing to proceed: .env is a symlink."
    exit 1
fi

if [ ! -f ".env" ]; then
    print_info "Generating cryptographically secure v2 secrets..."

    JWT_SECRET=$(generate_jwt_secret)
    ENCRYPTION_KEY=$(generate_encryption_key)
    DB_PASSWORD=$(generate_password)
    REDIS_PASSWORD=$(generate_password)

    # Validate generated encryption key length and entropy (must be 64 hex chars = 256-bit)
    if ! is_valid_encryption_key "$ENCRYPTION_KEY"; then
        print_error "Failed to generate valid 64-char hex ENCRYPTION_KEY."
        exit 1
    fi

    # --- Domain / HTTPS Prompt ---
    echo ""
    print_info "Domain & HTTPS Configuration (Caddy 2 Automatic HTTPS)"
    printf '  Enter your domain name (e.g. %bcloud.example.com%b) for automatic Let'\''s Encrypt HTTPS.\n' "${BOLD}" "${NC}"
    printf '  Or press %bEnter%b to run in HTTP mode on your server IP (port 80).\n' "${BOLD}" "${NC}"
    RAW_DOMAIN=""
    while true; do
        prompt_input RAW_DOMAIN "Domain [press Enter for HTTP on :80]: " ""

        # Strip accidental protocol / trailing slash
        RAW_DOMAIN="${RAW_DOMAIN#https://}"
        RAW_DOMAIN="${RAW_DOMAIN#http://}"
        RAW_DOMAIN="${RAW_DOMAIN%/}"

        if [ -z "$RAW_DOMAIN" ] || [ "$RAW_DOMAIN" = ":80" ]; then
            break
        fi

        if is_valid_domain "$RAW_DOMAIN"; then
            break
        fi

        print_error "Invalid domain name. Use an RFC 1123 hostname (letters, digits, hyphens, dots; e.g. cloud.example.com)."
        if [ ! -t 0 ] && [ ! -r /dev/tty ]; then
            exit 1
        fi
    done

    COOKIE_SECURE="auto"
    if [ -n "$RAW_DOMAIN" ] && [ "$RAW_DOMAIN" != ":80" ]; then
        DOMAIN_CONFIGURED="$RAW_DOMAIN"
        ALLOWED_ORIGINS="https://${RAW_DOMAIN}"
        print_success "Domain set to ${DOMAIN_CONFIGURED} (Caddy will provision HTTPS automatically)."
    else
        DOMAIN_CONFIGURED=":80"
        PUBLIC_IP=$(detect_public_ip)
        if [ "$PUBLIC_IP" = "localhost" ]; then
            ALLOWED_ORIGINS="http://localhost,http://127.0.0.1"
        else
            ALLOWED_ORIGINS="http://localhost,http://127.0.0.1,http://$(format_host_for_url "$PUBLIC_IP")"
        fi
        print_info "Running in HTTP mode on :80 (detected IP: ${PUBLIC_IP})."
    fi

    # --- Storage Backend Prompt ---
    echo ""
    print_info "Storage Backend Configuration"
    echo "  1) Local Disk (default — encrypted files in ./backend/storage)"
    echo "  2) S3-Compatible Object Storage (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel)"
    STORAGE_CHOICE=""
    prompt_input STORAGE_CHOICE "Choose storage backend [1/2, default 1]: " "1"

    STORAGE_BACKEND="local"
    S3_ENDPOINT=""
    S3_REGION="us-east-1"
    S3_BUCKET=""
    S3_ACCESS_KEY=""
    S3_SECRET_KEY=""
    S3_USE_PATH_STYLE="false"
    S3_PREFIX=""

    if [ "$STORAGE_CHOICE" = "2" ] || [ "${STORAGE_CHOICE,,}" = "s3" ]; then
        STORAGE_BACKEND="s3"
        echo ""
        print_info "Enter S3-compatible storage settings (files are AES-256-GCM encrypted before upload):"
        printf '  %bEndpoint examples:%b\n' "${CYAN}" "${NC}"
        echo "    AWS S3:         (leave blank)"
        echo "    Cloudflare R2:  https://<ACCOUNT_ID>.r2.cloudflarestorage.com  (region: auto)"
        echo "    MinIO:          http://minio:9000                              (path style: true)"
        echo "    Backblaze B2:   https://s3.<REGION>.backblazeb2.com"
        echo "    Yandex Cloud:   https://storage.yandexcloud.net                (region: ru-central1)"
        echo "    Selectel:       https://s3.ru-1.storage.selcloud.ru            (region: ru-1)"
        echo ""

        while true; do
            prompt_input S3_ENDPOINT "  S3 Endpoint URL [leave blank for AWS S3]: " ""
            if is_valid_s3_endpoint "$S3_ENDPOINT"; then
                break
            fi
            print_error "Invalid S3 endpoint URL (must be empty for AWS S3 or a valid http(s):// URL without placeholders like <ACCOUNT_ID>, credentials, whitespace, or query strings)."
            if [ ! -t 0 ] && [ ! -r /dev/tty ]; then
                exit 1
            fi
        done
        prompt_input S3_REGION "  S3 Region [us-east-1]: " "us-east-1"
        while true; do
            prompt_input S3_BUCKET "  S3 Bucket name (required): " ""
            if is_valid_s3_bucket "$S3_BUCKET"; then
                break
            fi
            print_error "Invalid S3 bucket name (3-63 lowercase letters/digits/hyphens/dots, no placeholders or consecutive dots)."
            if [ ! -t 0 ] && [ ! -r /dev/tty ]; then
                exit 1
            fi
        done
        while [ -z "$S3_ACCESS_KEY" ]; do
            prompt_input S3_ACCESS_KEY "  S3 Access Key ID (required): " ""
            if [ -z "$S3_ACCESS_KEY" ] && [ ! -t 0 ] && [ ! -r /dev/tty ]; then
                print_error "S3_ACCESS_KEY cannot be empty in non-interactive mode."
                exit 1
            fi
        done
        while [ -z "$S3_SECRET_KEY" ]; do
            prompt_secret S3_SECRET_KEY "  S3 Secret Access Key (required, hidden): "
            if [ -z "$S3_SECRET_KEY" ] && [ ! -t 0 ] && [ ! -r /dev/tty ]; then
                print_error "S3_SECRET_KEY cannot be empty in non-interactive mode."
                exit 1
            fi
        done

        PATH_STYLE_INPUT=""
        prompt_input PATH_STYLE_INPUT "  Use path-style URLs? (true for MinIO/self-hosted) [false]: " "false"
        if [ "${PATH_STYLE_INPUT,,}" = "true" ] || [ "${PATH_STYLE_INPUT,,}" = "y" ] || [ "${PATH_STYLE_INPUT,,}" = "yes" ]; then
            S3_USE_PATH_STYLE="true"
        else
            S3_USE_PATH_STYLE="false"
        fi
        prompt_input S3_PREFIX "  Optional key prefix inside bucket [empty]: " ""

        print_success "S3 storage configured for bucket '${S3_BUCKET}'."
    else
        print_success "Using local encrypted disk storage."
    fi

    # Create .env atomically via mktemp under umask 077 (chmod 600) + chown + mv
    ENV_FILE=".env"
    (
        umask 077
        tmp_env="$(mktemp ./.env.tmp.XXXXXX)"
        trap 'rm -f "$tmp_env"' EXIT
        printf '# Generated by 0x40 Cloud v2 installer\n' > "$tmp_env"
        write_env_kv "$tmp_env" "IMAGE_TAG" "$DEFAULT_IMAGE_TAG"
        write_env_kv "$tmp_env" "DOMAIN" "$DOMAIN_CONFIGURED"
        write_env_kv "$tmp_env" "HTTP_PORT" "80"
        write_env_kv "$tmp_env" "HTTPS_PORT" "443"
        write_env_kv "$tmp_env" "PUID" "$DEFAULT_STORAGE_PUID"
        write_env_kv "$tmp_env" "PGID" "$DEFAULT_STORAGE_PGID"
        write_env_kv "$tmp_env" "DB_PASSWORD" "$DB_PASSWORD"
        write_env_kv "$tmp_env" "REDIS_PASSWORD" "$REDIS_PASSWORD"
        write_env_kv "$tmp_env" "JWT_SECRET" "$JWT_SECRET"
        write_env_kv "$tmp_env" "JWT_EXPIRATION" "24h"
        write_env_kv "$tmp_env" "ENCRYPTION_KEY" "$ENCRYPTION_KEY"
        write_env_kv "$tmp_env" "COOKIE_SECURE" "$COOKIE_SECURE"
        write_env_kv "$tmp_env" "ALLOWED_ORIGINS" "$ALLOWED_ORIGINS"
        write_env_kv "$tmp_env" "STORAGE_BACKEND" "$STORAGE_BACKEND"
        write_env_kv "$tmp_env" "S3_ENDPOINT" "$S3_ENDPOINT"
        write_env_kv "$tmp_env" "S3_REGION" "$S3_REGION"
        write_env_kv "$tmp_env" "S3_BUCKET" "$S3_BUCKET"
        write_env_kv "$tmp_env" "S3_ACCESS_KEY" "$S3_ACCESS_KEY"
        write_env_kv "$tmp_env" "S3_SECRET_KEY" "$S3_SECRET_KEY"
        write_env_kv "$tmp_env" "S3_USE_PATH_STYLE" "$S3_USE_PATH_STYLE"
        write_env_kv "$tmp_env" "S3_PREFIX" "$S3_PREFIX"
        write_env_kv "$tmp_env" "STORAGE_LIMIT_BYTES" "10737418240"
        write_env_kv "$tmp_env" "MAX_UPLOAD_SIZE" "5368709120"
        write_env_kv "$tmp_env" "TRASH_RETENTION_DAYS" "30"
        write_env_kv "$tmp_env" "MAX_VERSIONS_PER_FILE" "10"
        write_env_kv "$tmp_env" "DISABLE_REGISTRATION" "true"
        chmod 600 "$tmp_env"
        if [ "$(id -u)" -eq 0 ] && { [ "$HOST_OP_UID" != "0" ] || [ "$HOST_OP_GID" != "0" ]; }; then
            chown "${HOST_OP_UID}:${HOST_OP_GID}" "$tmp_env"
        fi
        mv -f "$tmp_env" "$ENV_FILE"
        trap - EXIT
    )
    ENV_CREATED=1

    echo ""
    print_success ".env created atomically with chmod 600 and strong random secrets!"
    print_warn "IMPORTANT: Back up $(pwd)/.env in a secure password manager!"
    print_info "  JWT_SECRET:     [generated 48-byte random secret]"
    print_info "  ENCRYPTION_KEY: [generated 256-bit hex key]"
    print_info "  DB_PASSWORD:    [generated 32-char secret]"
    print_info "  REDIS_PASSWORD: [generated 32-char secret]"
else
    ENV_FILE=".env"
    print_info ".env file already exists. Enforcing chmod 600..."
    chmod 600 "$ENV_FILE" 2>/dev/null || run_privileged chmod 600 "$ENV_FILE"
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ] && [ "$HOST_OP_UID" != "0" ] && [ "$(stat -c '%u' "$ENV_FILE" 2>/dev/null || stat -f '%u' "$ENV_FILE" 2>/dev/null || echo '')" = "0" ]; then
        chown "${HOST_OP_UID}:${HOST_OP_GID}" "$ENV_FILE"
    fi

    # Read DOMAIN for summary output
    EXISTING_DOMAIN="$(read_env_val "$ENV_FILE" DOMAIN)"
    if [ -n "$EXISTING_DOMAIN" ]; then
        if [ "$EXISTING_DOMAIN" = ":80" ] || is_valid_domain "$EXISTING_DOMAIN"; then
            DOMAIN_CONFIGURED="$EXISTING_DOMAIN"
        else
            print_warn "Existing DOMAIN in .env does not match RFC 1123 hostname syntax; please review .env."
            ENV_WARNINGS=$((ENV_WARNINGS + 1))
        fi
    fi

    # Security checks on existing .env
    EXISTING_JWT="$(read_env_val "$ENV_FILE" JWT_SECRET)"
    if ! is_valid_jwt_secret "$EXISTING_JWT"; then
        print_error "SECURITY WARNING: Weak, low-entropy, or missing JWT_SECRET detected!"
        print_warn "Run '0x40-cloud' -> 'Generate / Rotate Secrets' to fix this."
        ENV_WARNINGS=$((ENV_WARNINGS + 1))
    fi

    EXISTING_ENC="$(read_env_val "$ENV_FILE" ENCRYPTION_KEY)"
    if ! is_valid_encryption_key "$EXISTING_ENC"; then
        print_error "SECURITY WARNING: Weak, low-entropy, missing, or non-256-bit ENCRYPTION_KEY detected!"
        print_warn "v2 requires a high-entropy 64-char hex (32 raw bytes) or 32-byte base64 key (openssl rand -hex 32)."
        ENV_WARNINGS=$((ENV_WARNINGS + 1))
    fi

    EXISTING_DB_PASS="$(read_env_val "$ENV_FILE" DB_PASSWORD)"
    if [ -z "$EXISTING_DB_PASS" ] || [ "$EXISTING_DB_PASS" = "postgres" ]; then
        print_warn "SECURITY WARNING: Default or empty DB_PASSWORD detected in .env."
        ENV_WARNINGS=$((ENV_WARNINGS + 1))
    fi

    EXISTING_REDIS_PASS="$(read_env_val "$ENV_FILE" REDIS_PASSWORD)"
    if [ -z "$EXISTING_REDIS_PASS" ]; then
        print_warn "SECURITY WARNING: REDIS_PASSWORD is missing in .env (required in v2)."
        ENV_WARNINGS=$((ENV_WARNINGS + 1))
    fi
fi

# 4. Harden Storage Directory Permissions
print_header "Setting up Storage Permissions"
STORAGE_DIR="./backend/storage"
if [ -L "$STORAGE_DIR" ]; then
    print_error "Refusing to modify storage directory: ${STORAGE_DIR} is a symlink."
    exit 1
fi
ENV_PUID="$(read_env_val .env PUID)"
ENV_PGID="$(read_env_val .env PGID)"
STORAGE_PUID="$(normalize_id "PUID" "${ENV_PUID:-$DEFAULT_STORAGE_PUID}")"
STORAGE_PGID="$(normalize_id "PGID" "${ENV_PGID:-$DEFAULT_STORAGE_PGID}")"

mkdir -p "$STORAGE_DIR"
STORAGE_CHOWN_OK=1
CURRENT_OWNER="$(stat -c '%u:%g' "$STORAGE_DIR" 2>/dev/null || echo '')"
if [ "$CURRENT_OWNER" != "${STORAGE_PUID}:${STORAGE_PGID}" ]; then
    if ! run_privileged chown -Rh "${STORAGE_PUID}:${STORAGE_PGID}" "$STORAGE_DIR" 2>/dev/null && \
       ! chown -Rh "${STORAGE_PUID}:${STORAGE_PGID}" "$STORAGE_DIR" 2>/dev/null; then
        STORAGE_CHOWN_OK=0
    fi
fi
if [ "$(id -u)" = "$STORAGE_PUID" ]; then
    chmod 700 "$STORAGE_DIR" 2>/dev/null || run_privileged chmod 700 "$STORAGE_DIR"
else
    run_privileged chmod 700 "$STORAGE_DIR"
fi
if [ "$STORAGE_CHOWN_OK" -eq 1 ]; then
    print_success "Storage directory ready (owner ${STORAGE_PUID}:${STORAGE_PGID}, mode 700)."
else
    print_warn "Could not set ownership of ${STORAGE_DIR} to ${STORAGE_PUID}:${STORAGE_PGID}; please verify permissions manually."
fi

# 5. Prepare Management TUI Image
print_header "Preparing Management Interface"

ENV_IMAGE_TAG="$(read_env_val .env IMAGE_TAG)"
if [[ "$ENV_IMAGE_TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
    INSTALL_IMAGE_TAG="$ENV_IMAGE_TAG"
else
    INSTALL_IMAGE_TAG="$DEFAULT_IMAGE_TAG"
fi

PINNED_BACKEND_DIGEST=""
PINNED_FRONTEND_DIGEST=""
PINNED_AIO_DIGEST=""
PINNED_MGMT_DIGEST=""

if [[ "$INSTALL_IMAGE_TAG" == v* ]]; then
    DIGESTS_URL="https://github.com/Dreamer0iQ/0x40-cloud/releases/download/${INSTALL_IMAGE_TAG}/image-digests.env"
    print_info "Fetching release image digests for ${INSTALL_IMAGE_TAG}..."
    if fetch_release_image_digests "$DIGESTS_URL"; then
        [ -n "$PINNED_BACKEND_DIGEST" ] && upsert_env_kv ".env" "BACKEND_IMAGE_DIGEST" "$PINNED_BACKEND_DIGEST"
        [ -n "$PINNED_FRONTEND_DIGEST" ] && upsert_env_kv ".env" "FRONTEND_IMAGE_DIGEST" "$PINNED_FRONTEND_DIGEST"
        [ -n "$PINNED_AIO_DIGEST" ] && upsert_env_kv ".env" "AIO_IMAGE_DIGEST" "$PINNED_AIO_DIGEST"
        print_success "Verified release image digests written to .env."
    else
        print_warn "Release image-digests.env unavailable for ${INSTALL_IMAGE_TAG}; will pin management image from local RepoDigests after pull."
    fi
fi

IMAGE_NAME="ghcr.io/dreamer0iq/0x40-cloud/management:${INSTALL_IMAGE_TAG}${PINNED_MGMT_DIGEST}"
LOCAL_IMAGE_NAME="0x40-cloud-management:${INSTALL_IMAGE_TAG}"
FINAL_IMAGE=""

print_info "Trying to pull $IMAGE_NAME..."
if "${DOCKER_ARGS[@]}" pull "$IMAGE_NAME" 2>/dev/null; then
    print_success "Management image pulled from registry."
    if [ -z "$PINNED_MGMT_DIGEST" ]; then
        LOCAL_MGMT_DIGEST="$(extract_repo_digest "$IMAGE_NAME" || true)"
        if [[ "$LOCAL_MGMT_DIGEST" =~ ^@sha256:[0-9a-f]{64}$ ]]; then
            PINNED_MGMT_DIGEST="$LOCAL_MGMT_DIGEST"
            IMAGE_NAME="ghcr.io/dreamer0iq/0x40-cloud/management:${INSTALL_IMAGE_TAG}${PINNED_MGMT_DIGEST}"
        fi
    fi
    if [ -n "$PINNED_MGMT_DIGEST" ]; then
        upsert_env_kv ".env" "MANAGEMENT_IMAGE_DIGEST" "$PINNED_MGMT_DIGEST"
        print_success "Management image pinned by immutable digest (${PINNED_MGMT_DIGEST})."
    fi
    FINAL_IMAGE="$IMAGE_NAME"
fi

if [ -z "$FINAL_IMAGE" ]; then
    print_info "Building management interface from source..."
    if "${DOCKER_ARGS[@]}" build --build-arg "VERSION=${DEFAULT_IMAGE_TAG#v}" -t "$LOCAL_IMAGE_NAME" ./management/; then
        print_success "Management image built successfully."
        FINAL_IMAGE="$LOCAL_IMAGE_NAME"
    else
        print_error "Failed to build management image."
        print_warn "Troubleshooting:"
        echo "  1. Check if Docker daemon is running"
        echo "  2. Ensure you have enough disk space"
        echo "  3. Add your user to docker group: sudo usermod -aG docker \$USER"
        echo "  4. Check management/Dockerfile for errors"
        exit 1
    fi
fi

# 6. Install Global '0x40-cloud' Command
print_header "System Integration"
print_info "Installing global command '0x40-cloud'..."
INSTALL_PATH="$(pwd)"

case "$DOCKER_CMD" in
    "docker"|"sudo docker") ;;
    *)
        print_error "Unexpected DOCKER_CMD value; aborting wrapper installation."
        exit 1
        ;;
esac

if [[ ! "$FINAL_IMAGE" =~ ^[A-Za-z0-9._/:@-]+$ ]]; then
    print_error "Invalid Docker image reference; aborting wrapper installation."
    exit 1
fi

if [ -L /usr/local/bin/0x40-cloud ]; then
    print_error "Refusing to overwrite symlink: /usr/local/bin/0x40-cloud"
    exit 1
fi

ESCAPED_INSTALL_PATH="$(printf '%q' "${INSTALL_PATH}")"
ESCAPED_DEFAULT_TAG="$(printf '%q' "${INSTALL_IMAGE_TAG}")"
run_privileged mkdir -p /usr/local/bin
WRAPPER_TMP="$(run_privileged mktemp /usr/local/bin/.0x40-cloud.tmp.XXXXXX)"
cleanup_wrapper_tmp() {
    if [ -n "${WRAPPER_TMP:-}" ]; then
        run_privileged rm -f "$WRAPPER_TMP" 2>/dev/null || true
    fi
}
trap cleanup_wrapper_tmp EXIT
{
    printf '#!/bin/bash\n'
    printf 'set -euo pipefail\n'
    printf 'INSTALL_PATH=%s\n' "$ESCAPED_INSTALL_PATH"
    printf 'DEFAULT_TAG=%s\n' "$ESCAPED_DEFAULT_TAG"
    printf 'DOCKER_CMD=(%s)\n' "$DOCKER_CMD"
    cat <<'EOF'
_ox40_stat_uid_mode() {
    if stat -c '%u:%a' "$1" >/dev/null 2>&1; then
        stat -c '%u:%a' "$1"
    else
        stat -f '%u:%Lp' "$1"
    fi
}

_ox40_check_host_safety() {
    local target="$1"
    local kind="$2"
    local required="$3"
    if [ -L "$target" ]; then
        printf 'Security error: refusing to use symlink %s.\nRemediation: remove the symlink and restore a real %s owned by root (or the installing sudo user).\n' "$target" "$kind" >&2
        exit 1
    fi
    if [ ! -e "$target" ]; then
        if [ "$required" -eq 1 ]; then
            printf 'Security error: required %s %s is missing.\n' "$kind" "$target" >&2
            exit 1
        fi
        return 0
    fi
    if [ "$kind" = "dir" ] && [ ! -d "$target" ]; then
        printf 'Security error: expected directory at %s.\n' "$target" >&2
        exit 1
    fi
    if [ "$kind" = "file" ] && [ ! -f "$target" ]; then
        printf 'Security error: expected regular file at %s.\n' "$target" >&2
        exit 1
    fi
    local meta uid mode
    meta="$(_ox40_stat_uid_mode "$target" 2>/dev/null || true)"
    uid="${meta%%:*}"
    mode="${meta#*:}"
    if ! [[ "$uid" =~ ^[0-9]+$ ]] || ! [[ "$mode" =~ ^[0-7]+$ ]]; then
        printf 'Security error: failed to inspect ownership and permissions of %s.\n' "$target" >&2
        exit 1
    fi
    if [ $((8#$mode & 022)) -ne 0 ]; then
        printf 'Security error: %s has unsafe group/world-writable permissions (mode %s).\nRemediation: chmod go-w %s\n' "$target" "$mode" "$target" >&2
        exit 1
    fi
    if [ "$(id -u)" -eq 0 ]; then
        local trusted_uid="${SUDO_UID:-0}"
        if [ "$uid" != "0" ] && [ "$uid" != "$trusted_uid" ]; then
            printf 'Security error: refusing to read or mount %s owned by untrusted UID %s while running as root.\nRemediation: sudo chown root:root %s\n' "$target" "$uid" "$target" >&2
            exit 1
        fi
    fi
}

_ox40_check_host_safety "${INSTALL_PATH}" "dir" 1
_ox40_check_host_safety "${INSTALL_PATH}/.env" "file" 0
_ox40_check_host_safety "${INSTALL_PATH}/docker-compose.yml" "file" 0
_ox40_check_host_safety "${INSTALL_PATH}/docker-compose.aio.yml" "file" 0
_ox40_check_host_safety "${INSTALL_PATH}/Caddyfile" "file" 0

TAG="$DEFAULT_TAG"
MGMT_DIGEST=""
ENV_FILE="${INSTALL_PATH}/.env"
if [ -f "$ENV_FILE" ] && [ ! -L "$ENV_FILE" ]; then
    RAW_LINE="$(grep -E '^[[:space:]]*(export[[:space:]]+)?IMAGE_TAG=' "$ENV_FILE" 2>/dev/null | tail -n1 || true)"
    if [ -n "$RAW_LINE" ]; then
        RAW_VAL="${RAW_LINE#*=}"
        RAW_VAL="${RAW_VAL//$'\r'/}"
        RAW_TAG="${RAW_VAL#"${RAW_VAL%%[![:blank:]]*}"}"
        case "$RAW_TAG" in
            \'*\'*)
                RAW_TAG="${RAW_TAG#\'}"
                RAW_TAG="${RAW_TAG%%\'*}"
                ;;
            \"*\"*)
                RAW_TAG="${RAW_TAG#\"}"
                RAW_TAG="${RAW_TAG%%\"*}"
                ;;
            *)
                RAW_TAG="${RAW_VAL%%[[:blank:]]#*}"
                RAW_TAG="${RAW_TAG#"${RAW_TAG%%[![:blank:]]*}"}"
                RAW_TAG="${RAW_TAG%"${RAW_TAG##*[![:blank:]]}"}"
                ;;
        esac
        if [[ "$RAW_TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
            TAG="$RAW_TAG"
        fi
    fi

    RAW_DIGEST_LINE="$(grep -E '^[[:space:]]*(export[[:space:]]+)?MANAGEMENT_IMAGE_DIGEST=' "$ENV_FILE" 2>/dev/null | tail -n1 || true)"
    if [ -n "$RAW_DIGEST_LINE" ]; then
        RAW_DIGEST_VAL="${RAW_DIGEST_LINE#*=}"
        RAW_DIGEST_VAL="${RAW_DIGEST_VAL//$'\r'/}"
        RAW_DIGEST="${RAW_DIGEST_VAL#"${RAW_DIGEST_VAL%%[![:blank:]]*}"}"
        case "$RAW_DIGEST" in
            \'*\'*)
                RAW_DIGEST="${RAW_DIGEST#\'}"
                RAW_DIGEST="${RAW_DIGEST%%\'*}"
                ;;
            \"*\"*)
                RAW_DIGEST="${RAW_DIGEST#\"}"
                RAW_DIGEST="${RAW_DIGEST%%\"*}"
                ;;
            *)
                RAW_DIGEST="${RAW_DIGEST_VAL%%[[:blank:]]#*}"
                RAW_DIGEST="${RAW_DIGEST#"${RAW_DIGEST%%[![:blank:]]*}"}"
                RAW_DIGEST="${RAW_DIGEST%"${RAW_DIGEST##*[![:blank:]]}"}"
                ;;
        esac
        if [[ "$RAW_DIGEST" =~ ^@sha256:[0-9a-f]{64}$ ]]; then
            MGMT_DIGEST="$RAW_DIGEST"
        fi
    fi
fi

IMAGE="ghcr.io/dreamer0iq/0x40-cloud/management:${TAG}${MGMT_DIGEST}"
if ! "${DOCKER_CMD[@]}" image inspect "$IMAGE" >/dev/null 2>&1; then
    if [ -n "$MGMT_DIGEST" ] && "${DOCKER_CMD[@]}" image inspect "ghcr.io/dreamer0iq/0x40-cloud/management${MGMT_DIGEST}" >/dev/null 2>&1; then
        IMAGE="ghcr.io/dreamer0iq/0x40-cloud/management${MGMT_DIGEST}"
    elif [ -z "$MGMT_DIGEST" ] && "${DOCKER_CMD[@]}" image inspect "0x40-cloud-management:${TAG}" >/dev/null 2>&1; then
        IMAGE="0x40-cloud-management:${TAG}"
    fi
fi

TTY_FLAGS=()
if [ -t 0 ] && [ -t 1 ]; then
    TTY_FLAGS=(-it)
elif [ -t 0 ]; then
    TTY_FLAGS=(-i)
fi

PROXY_FLAGS=()
for _pvar in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
    if [ -n "${!_pvar:-}" ]; then
        PROXY_FLAGS+=(-e "${_pvar}")
    fi
done

exec "${DOCKER_CMD[@]}" run ${TTY_FLAGS[@]+"${TTY_FLAGS[@]}"} --rm \
    --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE \
    --security-opt=no-new-privileges \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
    -e HOST_UID="${SUDO_UID:-$(id -u)}" \
    -e HOST_GID="${SUDO_GID:-$(id -g)}" \
    -e SKIP_IP_LOOKUP="${SKIP_IP_LOOKUP:-}" \
    -e OX40_WORKDIR="${INSTALL_PATH}" \
    ${PROXY_FLAGS[@]+"${PROXY_FLAGS[@]}"} \
    -v /var/run/docker.sock:/var/run/docker.sock \
    --mount type=bind,source="${INSTALL_PATH}",target="${INSTALL_PATH}" \
    -w "${INSTALL_PATH}" \
    "$IMAGE" "$@"
EOF
} | run_privileged tee "$WRAPPER_TMP" > /dev/null
run_privileged chmod 0755 "$WRAPPER_TMP"
run_privileged mv -f "$WRAPPER_TMP" /usr/local/bin/0x40-cloud
WRAPPER_TMP=""
trap - EXIT
print_success "Command '0x40-cloud' installed!"

# 7. Launch Management TUI (only when interactive TTY stdin + stdout are present)
TUI_HAS_TTY_IN=0
if [ -t 0 ] || { [ -r /dev/tty ] && { : < /dev/tty; } 2>/dev/null; }; then
    TUI_HAS_TTY_IN=1
fi
if [ "$TUI_HAS_TTY_IN" -eq 1 ] && [ -t 1 ]; then
    print_header "Launch"
    print_info "Starting Management Interface..."
    printf '%bUse arrow keys to navigate. Select '\''Start / Stop Cloud'\'' to launch all services.%b\n\n' "${CYAN}" "${NC}"
    TUI_TTY_FLAGS=()
    if [ -t 0 ] && [ -t 1 ]; then
        TUI_TTY_FLAGS=(-it)
    elif [ -t 1 ] && [ -r /dev/tty ]; then
        TUI_TTY_FLAGS=(-it)
    elif [ -t 0 ]; then
        TUI_TTY_FLAGS=(-i)
    fi
    TUI_PROXY_ARGS=()
    for _pvar in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
        if [ -n "${!_pvar:-}" ]; then
            TUI_PROXY_ARGS+=(-e "${_pvar}")
        fi
    done
    TUI_RUN_ARGS=(
        run
        ${TUI_TTY_FLAGS[@]+"${TUI_TTY_FLAGS[@]}"}
        --rm
        --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE
        --security-opt=no-new-privileges
        --read-only
        --tmpfs "/tmp:rw,noexec,nosuid,nodev,size=16m"
        -e "HOST_UID=${HOST_OP_UID}"
        -e "HOST_GID=${HOST_OP_GID}"
        -e "SKIP_IP_LOOKUP=${SKIP_IP_LOOKUP}"
        -e "OX40_WORKDIR=${INSTALL_PATH}"
        ${TUI_PROXY_ARGS[@]+"${TUI_PROXY_ARGS[@]}"}
        -v /var/run/docker.sock:/var/run/docker.sock
        --mount "type=bind,source=${INSTALL_PATH},target=${INSTALL_PATH}"
        -w "${INSTALL_PATH}"
        "$FINAL_IMAGE"
    )
    if [ -t 0 ]; then
        "${DOCKER_ARGS[@]}" "${TUI_RUN_ARGS[@]}" || true
    else
        "${DOCKER_ARGS[@]}" "${TUI_RUN_ARGS[@]}" < /dev/tty || true
    fi
fi

# 8. Final Summary
if [ -z "$PUBLIC_IP" ] && { [ "$DOMAIN_CONFIGURED" = ":80" ] || [ -z "$DOMAIN_CONFIGURED" ]; }; then
    PUBLIC_IP=$(detect_public_ip)
fi

print_header "Installation Complete"
print_success "Run '0x40-cloud' anytime to manage your cloud."
echo ""
print_warn "SECURITY CHECKLIST:"
if [ "$ENV_CREATED" -eq 1 ]; then
    printf '  %b✓%b Cryptographically strong secrets generated (chmod 600 .env)\n' "${GREEN}" "${NC}"
elif [ "$ENV_WARNINGS" -eq 0 ]; then
    printf '  %b✓%b Existing .env secrets verified (chmod 600 .env)\n' "${GREEN}" "${NC}"
else
    printf '  %b⚠%b  Existing .env has %d security warning(s) — fix them via '\''0x40-cloud'\'' before exposing publicly\n' "${YELLOW}" "${NC}" "${ENV_WARNINGS}"
fi
printf '  %b✓%b Storage permissions hardened (owner %s:%s, chmod 700)\n' "${GREEN}" "${NC}" "${STORAGE_PUID}" "${STORAGE_PGID}"
printf '  %b✓%b Postgres & Redis isolated on internal-only network (0x40-internal); edge services on 0x40-edge\n' "${GREEN}" "${NC}"
if [ "$DOMAIN_CONFIGURED" != ":80" ] && [ -n "$DOMAIN_CONFIGURED" ]; then
    printf '  %b✓%b Caddy 2 automatic HTTPS enabled for %b%s%b\n' "${GREEN}" "${NC}" "${BOLD}" "${DOMAIN_CONFIGURED}" "${NC}"
else
    printf '  %b⚠%b  Running over HTTP — configure a domain via '\''0x40-cloud'\'' -> '\''Configure Domain & HTTPS'\'' before exposing publicly\n' "${YELLOW}" "${NC}"
fi
printf '  %b⚠%b  Back up %b%s/.env%b safely (losing ENCRYPTION_KEY makes encrypted files unrecoverable)\n' "${YELLOW}" "${NC}" "${BOLD}" "${INSTALL_PATH}" "${NC}"
printf '  %b⚠%b  Complete the First-Run Setup Wizard to create your Admin account (public registration is disabled by default) and enable 2FA / Passkeys\n' "${YELLOW}" "${NC}"
echo ""
printf '%bQuick commands:%b\n' "${CYAN}" "${NC}"
printf '  %b0x40-cloud%b             - Open management TUI\n' "${BOLD}" "${NC}"
printf '  %bdocker compose up -d%b   - Start all services manually\n' "${BOLD}" "${NC}"
printf '  %bdocker compose logs -f%b - Follow service logs\n' "${BOLD}" "${NC}"
echo ""
printf '%bAccess your cloud:%b\n' "${CYAN}" "${NC}"
if [ "$DOMAIN_CONFIGURED" != ":80" ] && [ -n "$DOMAIN_CONFIGURED" ]; then
    printf '  URL: %bhttps://%s%b\n' "${BOLD}" "${DOMAIN_CONFIGURED}" "${NC}"
else
    printf '  URL: %bhttp://%s%b\n' "${BOLD}" "$(format_host_for_url "${PUBLIC_IP}")" "${NC}"
fi
echo ""
