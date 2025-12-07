#!/usr/bin/env bash
# deploy_splunk.sh - Automated Splunk deployment with security configurations

set -euo pipefail

# Configuration
SPLUNK_VERSION="9.0.5"
SPLUNK_TAR="splunk-${SPLUNK_VERSION}-Linux-x86_64.tgz"
SPLUNK_URL="https://download.splunk.com/products/splunk/releases/${SPLUNK_VERSION}/linux/${SPLUNK_TAR}"
INSTALL_DIR="/opt/splunk"
CONFIG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../configs"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() { echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')]${NC} $1"; }
warn() { echo -e "${YELLOW}[$(date +'%Y-%m-%d %H:%M:%S')] WARNING:${NC} $1"; }
error() { echo -e "${RED}[$(date +'%Y-%m-%d %H:%M:%S')] ERROR:${NC} $1"; }

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root"
        exit 1
    fi
}

# Download Splunk
download_splunk() {
    log "Downloading Splunk ${SPLUNK_VERSION}..."
    
    if [[ ! -f "$SPLUNK_TAR" ]]; then
        wget -O "$SPLUNK_TAR" "$SPLUNK_URL"
    else
        log "Splunk tarball already exists"
    fi
}

# Install Splunk
install_splunk() {
    log "Installing Splunk..."
    
    # Extract Splunk
    tar -xzf "$SPLUNK_TAR" -C /opt/
    
    # Set permissions
    chown -R splunk:splunk "$INSTALL_DIR"
    
    # Create splunk user if not exists
    if ! id "splunk" &>/dev/null; then
        useradd -r -m -s /bin/bash splunk
    fi
}

# Configure Splunk
configure_splunk() {
    log "Configuring Splunk for security monitoring..."
    
    # Create directories
    mkdir -p "$CONFIG_DIR/splunk"
    mkdir -p "$INSTALL_DIR/etc/apps/security_monitor/local"
    
    # Create inputs.conf
    cat > "$INSTALL_DIR/etc/apps/security_monitor/local/inputs.conf" << 'EOF'
[monitor:///var/log/auth.log]
index = security
sourcetype = linux_auth
disabled = false

[monitor:///var/log/syslog]
index = security
sourcetype = linux_syslog
disabled = false

[monitor:///var/log/apache2/access.log]
index = security
sourcetype = apache_access
disabled = false

[monitor:///var/log/nginx/access.log]
index = security
sourcetype = nginx_access
disabled = false
EOF
    
    # Create indexes.conf
    cat > "$INSTALL_DIR/etc/apps/security_monitor/local/indexes.conf" << 'EOF'
[security]
homePath = $SPLUNK_DB/security/db
coldPath = $SPLUNK_DB/security/colddb
thawedPath = $SPLUNK_DB/security/thaweddb
maxDataSize = 10
frozenTimePeriodInSecs = 2592000
EOF
    
    # Create props.conf for field extraction
    cat > "$INSTALL_DIR/etc/apps/security_monitor/local/props.conf" << 'EOF'
[linux_auth]
TIME_PREFIX = ^
MAX_TIMESTAMP_LOOKAHEAD = 20
EXTRACT-ip_address = (?P<ip_address>\b(?:\d{1,3}\.){3}\d{1,3}\b)
EXTRACT-username = user\s+(?P<username>\w+)|(?P<username>\w+)\s+user

[apache_access]
EXTRACT-client_ip = ^(?P<client_ip>\S+)
EXTRACT-method = \s+(?P<method>\w+)\s+
EXTRACT-status = \s+(?P<status>\d{3})\s+
EXTRACT-user_agent = "(?P<user_agent>[^"]*)"\s*$
EOF
    
    # Create saved searches
    cat > "$INSTALL_DIR/etc/apps/security_monitor/local/savedsearches.conf" << 'EOF'
[Failed Login Attempts]
search = index=security sourcetype=linux_auth "failed login" OR "authentication failure"
dispatch.earliest_time = -24h@h
dispatch.latest_time = now
alert.severity = 3
alert.suppress = 0
alert.track = 1

[Privilege Escalation]
search = index=security sourcetype=linux_auth "sudo:" OR "su:"
dispatch.earliest_time = -24h@h
dispatch.latest_time = now
alert.severity = 4
alert.suppress = 0
alert.track = 1

[Web Attack Detection]
search = index=security (sourcetype=apache_access OR sourcetype=nginx_access) status=4* OR status=5*
dispatch.earliest_time = -24h@h
dispatch.latest_time = now
alert.severity = 3
alert.suppress = 0
alert.track = 1
EOF
}

# Start Splunk
start_splunk() {
    log "Starting Splunk..."
    
    # Accept license
    sudo -u splunk "$INSTALL_DIR/bin/splunk" start --accept-license
    
    # Enable boot-start
    sudo -u splunk "$INSTALL_DIR/bin/splunk" enable boot-start
    
    # Create admin user (optional)
    # sudo -u splunk "$INSTALL_DIR/bin/splunk" edit user admin -password newpassword -role admin
    
    log "Splunk started successfully"
    log "Web interface: http://localhost:8000"
    log "Default credentials: admin/changeme"
}

# Main deployment function
main() {
    log "Starting Splunk deployment..."
    
    check_root
    download_splunk
    install_splunk
    configure_splunk
    start_splunk
    
    log "Splunk deployment completed!"
    warn "Remember to change default admin password"
}

# Run main function
main "$@"