#!/bin/bash
set -euo pipefail

DEFAULT_IMAGE_TAG="v2.6.2"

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

# Canonical non-zero decimal UID/GID validator in [1, 65534]
normalize_id() {
    local val="${1:-}"
    case "$val" in
        ''|0*|*[!0-9]*|??????*)
            printf '1000'
            return 0
            ;;
    esac
    if (( 10#$val < 1 || 10#$val > 65534 )); then
        printf '1000'
        return 0
    fi
    printf '%s' "$val"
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
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

# 32-char random hex password (safe for .env / Docker Compose interpolation)
generate_password() {
    if command -v openssl &> /dev/null; then
        openssl rand -hex 16 | tr -d '\n'
    else
        head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

detect_public_ip() {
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
    # Strip CR/LF to prevent env line injection and escape '$' as '$$' for Docker Compose interpolation safety
    val="${val//$'\r'/}"
    val="${val//$'\n'/}"
    val="${val//\$/\$\$}"
    printf '%s=%s\n' "$key" "$val" >> "$file"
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
    print_warn "Docker is not installed. Installing..."
    DOCKER_INSTALL_SCRIPT="$(mktemp "${TMPDIR:-/tmp}/0x40-get-docker.XXXXXX")"
    trap 'rm -f "$DOCKER_INSTALL_SCRIPT"' EXIT
    if command -v curl &> /dev/null; then
        curl -fsSL https://get.docker.com -o "$DOCKER_INSTALL_SCRIPT"
    elif command -v wget &> /dev/null; then
        wget -qO "$DOCKER_INSTALL_SCRIPT" https://get.docker.com
    else
        rm -f "$DOCKER_INSTALL_SCRIPT"
        print_error "Error: neither curl nor wget found. Cannot install Docker."
        exit 1
    fi
    sh "$DOCKER_INSTALL_SCRIPT"
    rm -f "$DOCKER_INSTALL_SCRIPT"
    trap - EXIT
    print_success "Docker installed successfully."

    if command -v systemctl &> /dev/null; then
        sudo systemctl start docker || true
        sudo systemctl enable docker || true
    fi
else
    print_success "Docker is already installed."
fi

# Check Docker permissions
DOCKER_CMD="docker"
DOCKER_ARGS=(docker)
if ! docker ps >/dev/null 2>&1; then
    if sudo docker ps >/dev/null 2>&1; then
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
if [ -f "./docker-compose.yml" ] && [ -d "./management" ] && [ -f "./Caddyfile" ]; then
    print_info "Running inside existing 0x40-cloud directory."
elif [ -d "$INSTALL_DIR" ]; then
    print_info "Directory $INSTALL_DIR already exists. Updating..."
    cd "$INSTALL_DIR"
    git pull || print_warn "git pull failed; continuing with local copy."
    print_success "Updated successfully."
else
    print_info "Cloning repository..."
    git clone "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
    print_success "Cloned successfully."
fi

# 3. Interactive Configuration & .env Creation
print_header "Configuration"

DOMAIN_CONFIGURED=":80"
PUBLIC_IP=""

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

    # Validate generated encryption key length (must be 64 hex chars = 256-bit)
    if [ "${#ENCRYPTION_KEY}" -ne 64 ]; then
        print_error "Failed to generate 64-char hex ENCRYPTION_KEY."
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

        prompt_input S3_ENDPOINT "  S3 Endpoint URL [leave blank for AWS S3]: " ""
        prompt_input S3_REGION "  S3 Region [us-east-1]: " "us-east-1"
        while [ -z "$S3_BUCKET" ]; do
            prompt_input S3_BUCKET "  S3 Bucket name (required): " ""
            if [ -z "$S3_BUCKET" ] && [ ! -t 0 ] && [ ! -r /dev/tty ]; then
                print_error "S3_BUCKET cannot be empty in non-interactive mode."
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

    # Create .env atomically via mktemp under umask 077 (chmod 600) + mv
    (
        umask 077
        tmp_env="$(mktemp ./.env.tmp.XXXXXX)"
        trap 'rm -f "$tmp_env"' EXIT
        printf '# Generated by 0x40 Cloud v2 installer\n' > "$tmp_env"
        write_env_kv "$tmp_env" "IMAGE_TAG" "$DEFAULT_IMAGE_TAG"
        write_env_kv "$tmp_env" "DOMAIN" "$DOMAIN_CONFIGURED"
        write_env_kv "$tmp_env" "HTTP_PORT" "80"
        write_env_kv "$tmp_env" "HTTPS_PORT" "443"
        write_env_kv "$tmp_env" "PUID" "1000"
        write_env_kv "$tmp_env" "PGID" "1000"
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
        mv -f "$tmp_env" .env
        trap - EXIT
    )

    echo ""
    print_success ".env created atomically with chmod 600 and strong random secrets!"
    print_warn "IMPORTANT: Back up $(pwd)/.env in a secure password manager!"
    print_info "  JWT_SECRET:     [generated 48-byte random secret]"
    print_info "  ENCRYPTION_KEY: [generated 256-bit hex key]"
    print_info "  DB_PASSWORD:    [generated 32-char secret]"
    print_info "  REDIS_PASSWORD: [generated 32-char secret]"
else
    print_info ".env file already exists. Enforcing chmod 600..."
    chmod 600 .env

    # Read DOMAIN for summary output
    EXISTING_DOMAIN=$(grep -E '^DOMAIN=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r' || true)
    if [ -n "$EXISTING_DOMAIN" ]; then
        if [ "$EXISTING_DOMAIN" = ":80" ] || is_valid_domain "$EXISTING_DOMAIN"; then
            DOMAIN_CONFIGURED="$EXISTING_DOMAIN"
        else
            print_warn "Existing DOMAIN in .env does not match RFC 1123 hostname syntax; please review .env."
        fi
    fi

    # Security checks on existing .env
    if grep -qE '^JWT_SECRET=(change-this|your-secret-key|MUST_CHANGE|$)' .env 2>/dev/null; then
        print_error "SECURITY WARNING: Weak or missing JWT_SECRET detected!"
        print_warn "Run '0x40-cloud' -> 'Generate / Rotate Secrets' to fix this."
    fi

    EXISTING_ENC=$(grep -E '^ENCRYPTION_KEY=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r' || true)
    if [ "$EXISTING_ENC" = "12345678901234567890123456789012" ] || [ "${#EXISTING_ENC}" -lt 43 ]; then
        print_error "SECURITY WARNING: Weak or non-256-bit ENCRYPTION_KEY detected!"
        print_warn "v2 requires a 64-char hex (32 raw bytes) or 32-byte base64 key (openssl rand -hex 32)."
    fi

    if grep -qE '^DB_PASSWORD=(postgres|)$' .env 2>/dev/null; then
        print_warn "SECURITY WARNING: Default or empty DB_PASSWORD detected in .env."
    fi

    if ! grep -qE '^REDIS_PASSWORD=.+' .env 2>/dev/null; then
        print_warn "SECURITY WARNING: REDIS_PASSWORD is missing in .env (required in v2)."
    fi
fi

# 4. Harden Storage Directory Permissions
print_header "Setting up Storage Permissions"
STORAGE_DIR="./backend/storage"
if [ -L "$STORAGE_DIR" ]; then
    print_error "Refusing to modify storage directory: ${STORAGE_DIR} is a symlink."
    exit 1
fi
ENV_PUID="$(grep -E '^PUID=' .env 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '\r' || true)"
ENV_PGID="$(grep -E '^PGID=' .env 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '\r' || true)"
STORAGE_PUID="$(normalize_id "$ENV_PUID")"
STORAGE_PGID="$(normalize_id "$ENV_PGID")"

mkdir -p "$STORAGE_DIR"
sudo chown -Rh "${STORAGE_PUID}:${STORAGE_PGID}" "$STORAGE_DIR" 2>/dev/null || chown -Rh "${STORAGE_PUID}:${STORAGE_PGID}" "$STORAGE_DIR" 2>/dev/null || true
chmod 700 "$STORAGE_DIR"
print_success "Storage directory ready (owner ${STORAGE_PUID}:${STORAGE_PGID}, mode 700)."

# 5. Prepare Management TUI Image
print_header "Preparing Management Interface"

ENV_IMAGE_TAG="$(grep -E '^IMAGE_TAG=' .env 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '\r' || true)"
if [[ "$ENV_IMAGE_TAG" =~ ^[A-Za-z0-9._-]+$ ]]; then
    INSTALL_IMAGE_TAG="$ENV_IMAGE_TAG"
else
    INSTALL_IMAGE_TAG="$DEFAULT_IMAGE_TAG"
fi

IMAGE_NAME="ghcr.io/dreamer0iq/0x40-cloud/management:${INSTALL_IMAGE_TAG}"
LOCAL_IMAGE_NAME="0x40-cloud-management:${INSTALL_IMAGE_TAG}"
FINAL_IMAGE=""

print_info "Trying to pull $IMAGE_NAME..."
if "${DOCKER_ARGS[@]}" pull "$IMAGE_NAME" 2>/dev/null; then
    print_success "Management image pulled from registry."
    FINAL_IMAGE="$IMAGE_NAME"
fi

if [ -z "$FINAL_IMAGE" ]; then
    print_info "Building management interface from source..."
    if "${DOCKER_ARGS[@]}" build -t "$LOCAL_IMAGE_NAME" ./management/; then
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

ESCAPED_WORKDIR_MOUNT="$(printf '%q' "${INSTALL_PATH}:/app/workdir")"
sudo mkdir -p /usr/local/bin
printf '#!/bin/bash\nexec %s run -it --rm \\\n    -v /var/run/docker.sock:/var/run/docker.sock \\\n    -v %s \\\n    "%s"\n' \
    "$DOCKER_CMD" "$ESCAPED_WORKDIR_MOUNT" "$FINAL_IMAGE" \
    | sudo tee /usr/local/bin/0x40-cloud > /dev/null
sudo chmod 0755 /usr/local/bin/0x40-cloud
print_success "Command '0x40-cloud' installed!"

# 7. Launch Management TUI (if interactive TTY is present)
if [ -t 0 ] || [ -r /dev/tty ]; then
    print_header "Launch"
    print_info "Starting Management Interface..."
    printf '%bUse arrow keys to navigate. Select '\''Start / Stop Cloud'\'' to launch all services.%b\n\n' "${CYAN}" "${NC}"
    "${DOCKER_ARGS[@]}" run -it --rm \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "${INSTALL_PATH}:/app/workdir" \
        "$FINAL_IMAGE" || true
fi

# 8. Final Summary
if [ -z "$PUBLIC_IP" ] && { [ "$DOMAIN_CONFIGURED" = ":80" ] || [ -z "$DOMAIN_CONFIGURED" ]; }; then
    PUBLIC_IP=$(detect_public_ip)
fi

print_header "Installation Complete"
print_success "Run '0x40-cloud' anytime to manage your cloud."
echo ""
print_warn "SECURITY CHECKLIST:"
printf '  %b✓%b Cryptographically strong secrets generated (chmod 600 .env)\n' "${GREEN}" "${NC}"
printf '  %b✓%b Storage permissions hardened (owner %s:%s, chmod 700)\n' "${GREEN}" "${NC}" "${STORAGE_PUID}" "${STORAGE_PGID}"
printf '  %b✓%b Postgres, Redis, Backend & Frontend isolated on internal Docker network\n' "${GREEN}" "${NC}"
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
