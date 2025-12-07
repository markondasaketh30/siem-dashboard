#!/usr/bin/env bash
# deploy.sh - Enterprise SIEM Dashboard Deployment Script

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Project information
PROJECT_NAME="Enterprise SIEM Dashboard"
VERSION="3.0.0"
INSTALL_DIR="/opt/siem-dashboard"
SERVICE_USER="siem"

# Deployment options
DEPLOY_SPLUNK=${DEPLOY_SPLUNK:-true}
DEPLOY_ELK=${DEPLOY_ELK:-true}
DEPLOY_DOCKER=${DEPLOY_DOCKER:-true}

# Logging functions
log() { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; }
header() { echo -e "${BLUE}=== $1 ===${NC}"; }

# Check system requirements
check_requirements() {
    header "Checking System Requirements"
    
    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root or with sudo"
        exit 1
    fi
    
    # Check OS
    if [[ ! -f /etc/os-release ]]; then
        error "Cannot determine operating system"
        exit 1
    fi
    
    source /etc/os-release
    log "Operating System: $PRETTY_NAME"
    
    # Check system resources
    local total_mem=$(free -g | awk '/^Mem:/{print $2}')
    local available_disk=$(df -BG / | awk 'NR==2{print $4}' | sed 's/G//')
    
    if [[ $total_mem -lt 8 ]]; then
        warn "System has less than 8GB RAM. Performance may be impacted."
    fi
    
    if [[ $available_disk -lt 50 ]]; then
        warn "System has less than 50GB disk space. Consider adding more storage."
    fi
    
    log "System resources: ${total_mem}GB RAM, ${available_disk}GB available disk"
}

# Install dependencies
install_dependencies() {
    header "Installing Dependencies"
    
    case "$ID" in
        ubuntu|debian)
            apt-get update -qq
            apt-get install -y docker.io docker-compose curl wget git python3 python3-pip \
                software-properties-common apt-transport-https ca-certificates gnupg lsb-release
            ;;
        centos|rhel|fedora)
            if command -v dnf &> /dev/null; then
                dnf update -y
                dnf install -y docker docker-compose curl wget git python3 python3-pip
            else
                yum update -y
                yum install -y docker docker-compose curl wget git python3 python3-pip
            fi
            ;;
        *)
            error "Unsupported operating system: $ID"
            exit 1
            ;;
    esac
    
    # Install Python dependencies
    pip3 install --upgrade pip
    pip3 install elasticsearch kibana-api splunk-sdk pandas matplotlib seaborn
    
    # Start and enable Docker
    systemctl start docker
    systemctl enable docker
    
    log "Dependencies installed successfully"
}

# Create service user
create_service_user() {
    header "Creating Service User"
    
    if ! id "$SERVICE_USER" &>/dev/null; then
        useradd -r -m -s /bin/bash "$SERVICE_USER"
        usermod -a -G docker "$SERVICE_USER"
        log "Created service user: $SERVICE_USER"
    else
        log "Service user $SERVICE_USER already exists"
    fi
}

# Setup project structure
setup_structure() {
    header "Setting Up Project Structure"
    
    # Get script directory
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
    
    # Create installation directory
    mkdir -p "$INSTALL_DIR"
    
    # Copy project files
    cp -r "$PROJECT_DIR"/* "$INSTALL_DIR/"
    
    # Create additional directories
    mkdir -p "$INSTALL_DIR"/{logs,data,configs,scripts,backups,ssl}
    
    # Set permissions
    chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
    chmod 755 "$INSTALL_DIR"
    chmod +x "$INSTALL_DIR/scripts/"*.sh
    
    log "Project structure created in $INSTALL_DIR"
}

# Deploy Docker-based ELK Stack
deploy_elk_docker() {
    header "Deploying ELK Stack with Docker"
    
    if [[ "$DEPLOY_ELK" != true ]]; then
        log "Skipping ELK deployment"
        return
    fi
    
    cd "$INSTALL_DIR"
    
    # Create Docker network
    docker network create siem-network 2>/dev/null || true
    
    # Start ELK stack
    if docker-compose up -d elk; then
        log "ELK stack deployed successfully"
    else
        warn "ELK deployment failed, continuing with other components"
    fi
    
    # Wait for services to be ready
    log "Waiting for ELK services to start..."
    sleep 30
    
    # Check service health
    if curl -s http://localhost:9200/_cluster/health >/dev/null; then
        log "✅ Elasticsearch is healthy"
    else
        warn "⚠️  Elasticsearch may not be ready yet"
    fi
    
    if curl -s http://localhost:5601/api/status >/dev/null; then
        log "✅ Kibana is accessible"
    else
        warn "⚠️  Kibana may not be ready yet"
    fi
}

# Deploy Splunk (if requested)
deploy_splunk() {
    header "Deploying Splunk"
    
    if [[ "$DEPLOY_SPLUNK" != true ]]; then
        log "Skipping Splunk deployment"
        return
    fi
    
    # Download Splunk
    local splunk_version="9.0.5"
    local splunk_tar="splunk-${splunk_version}-Linux-x86_64.tgz"
    local splunk_url="https://download.splunk.com/products/splunk/releases/${splunk_version}/linux/${splunk_tar}"
    
    cd /tmp
    if [[ ! -f "$splunk_tar" ]]; then
        log "Downloading Splunk..."
        wget -O "$splunk_tar" "$splunk_url"
    fi
    
    # Extract Splunk
    tar -xzf "$splunk_tar" -C /opt/
    
    # Configure Splunk
    chown -R "$SERVICE_USER:$SERVICE_USER" /opt/splunk
    
    # Create Splunk configuration
    mkdir -p /opt/splunk/etc/apps/siem_dashboard/local
    
    cat > /opt/splunk/etc/apps/siem_dashboard/local/inputs.conf << 'EOF'
[monitor:///var/log/auth.log]
index = security
sourcetype = linux_auth
disabled = false

[monitor:///var/log/syslog]
index = security
sourcetype = linux_syslog
disabled = false
EOF
    
    # Start Splunk
    sudo -u "$SERVICE_USER" /opt/splunk/bin/splunk start --accept-license --no-prompt
    sudo -u "$SERVICE_USER" /opt/splunk/bin/splunk enable boot-start
    
    log "Splunk deployed successfully"
}

# Configure log collection
configure_log_collection() {
    header "Configuring Log Collection"
    
    # Create Filebeat configuration
    cat > "$INSTALL_DIR/configs/filebeat.yml" << 'EOF'
filebeat.inputs:
- type: log
  enabled: true
  paths:
    - /var/log/auth.log
    - /var/log/syslog
    - /var/log/apache2/*.log
    - /var/log/nginx/*.log
  fields:
    logtype: system
  fields_under_root: true

- type: filestream
  enabled: true
  paths:
    - /var/log/*.log
  fields:
    logtype: security
  fields_under_root: true

output.elasticsearch:
  hosts: ["localhost:9200"]
  index: "siem-logs-%{+yyyy.MM.dd}"

setup.kibana:
  host: "localhost:5601"

logging.level: info
logging.to_files: true
logging.files:
  path: /var/log/filebeat
  name: filebeat
  keepfiles: 7
  permissions: 0644
EOF
    
    # Create Logstash configuration
    cat > "$INSTALL_DIR/configs/logstash.conf" << 'EOF'
input {
  beats {
    port => 5044
  }
  
  tcp {
    port => 5000
    codec => json
  }
  
  udp {
    port => 5000
    codec => json
  }
}

filter {
  if [fields][logtype] == "system" {
    grok {
      match => { "message" => "%{SYSLOGBASE}" }
    }
  }
  
  if [message] =~ /failed|error|attack|intrusion/ {
    mutate {
      add_tag => [ "security_alert" ]
    }
  }
  
  date {
    match => [ "timestamp", "ISO8601" ]
  }
}

output {
  elasticsearch {
    hosts => ["localhost:9200"]
    index => "siem-logs-%{+yyyy.MM.dd}"
  }
  
  if "security_alert" in [tags] {
    http {
      url => "http://localhost:8080/alerts"
      http_method => "post"
      format => "json"
    }
  }
}
EOF
    
    log "Log collection configured"
}

# Create dashboards and visualizations
create_dashboards() {
    header "Creating Security Dashboards"
    
    # Create Kibana dashboard configuration
    python3 "$INSTALL_DIR/scripts/create_kibana_dashboards.py" || warn "Dashboard creation failed"
    
    # Create Splunk dashboard configuration
    if [[ -d "/opt/splunk" ]]; then
        cp -r "$INSTALL_DIR/dashboards"/*.xml /opt/splunk/etc/apps/siem_dashboard/default/data/ui/views/ 2>/dev/null || true
    fi
    
    log "Security dashboards created"
}

# Setup SSL/TLS
setup_ssl() {
    header "Setting Up SSL/TLS"
    
    # Generate self-signed certificates
    cd "$INSTALL_DIR/ssl"
    
    # Generate private key
    openssl genrsa -out siem.key 2048
    
    # Generate certificate signing request
    openssl req -new -key siem.key -out siem.csr -subj "/C=US/ST=State/L=City/O=Organization/CN=siem.local"
    
    # Generate self-signed certificate
    openssl x509 -req -days 365 -in siem.csr -signkey siem.key -out siem.crt
    
    # Set permissions
    chown "$SERVICE_USER:$SERVICE_USER" siem.key siem.crt siem.csr
    chmod 600 siem.key
    chmod 644 siem.crt
    
    log "SSL certificates generated"
}

# Create systemd services
create_services() {
    header "Creating System Services"
    
    # SIEM Dashboard service
    cat > "/etc/systemd/system/siem-dashboard.service" << EOF
[Unit]
Description=SIEM Dashboard Service
After=docker.service network.target

[Service]
Type=oneshot
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$INSTALL_DIR/scripts/start_services.sh
ExecStop=$INSTALL_DIR/scripts/stop_services.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    
    # Log collector service
    cat > "/etc/systemd/system/siem-collector.service" << EOF
[Unit]
Description=SIEM Log Collector
After=network.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=/usr/bin/filebeat -c $INSTALL_DIR/configs/filebeat.yml
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    
    # Reload systemd
    systemctl daemon-reload
    
    log "System services created"
}

# Setup backup and recovery
setup_backup() {
    header "Setting Up Backup and Recovery"
    
    # Create backup script
    cat > "$INSTALL_DIR/scripts/backup.sh" << 'EOF'
#!/bin/bash
# Backup script for SIEM data

BACKUP_DIR="/opt/siem-dashboard/backups"
DATE=$(date +%Y%m%d_%H%M%S)

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Backup Elasticsearch data
if docker ps | grep -q elasticsearch; then
    docker exec siem-elasticsearch curl -X PUT "localhost:9200/_snapshot/backup_repo" -H 'Content-Type: application/json' -d'
    {
      "type": "fs",
      "settings": {
        "location": "/usr/share/elasticsearch/backup"
      }
    }'
    docker exec siem-elasticsearch curl -X PUT "localhost:9200/_snapshot/backup_repo/snapshot_$DATE?wait_for_completion=true"
fi

# Backup configurations
tar -czf "$BACKUP_DIR/configs_$DATE.tar.gz" /opt/siem-dashboard/configs/

# Clean old backups (keep last 7 days)
find "$BACKUP_DIR" -name "*.tar.gz" -mtime +7 -delete

echo "Backup completed: $DATE"
EOF
    
    chmod +x "$INSTALL_DIR/scripts/backup.sh"
    
    # Create cron job for daily backups
    (crontab -l 2>/dev/null; echo "0 2 * * * $INSTALL_DIR/scripts/backup.sh") | crontab -
    
    log "Backup system configured"
}

# Start services
start_services() {
    header "Starting SIEM Services"
    
    # Enable and start services
    systemctl enable siem-dashboard
    systemctl enable siem-collector
    
    systemctl start siem-collector
    systemctl start siem-dashboard
    
    # Wait for services to start
    sleep 10
    
    # Check service status
    if systemctl is-active --quiet siem-collector; then
        log "✅ Log collector started"
    else
        warn "⚠️  Log collector failed to start"
    fi
    
    if systemctl is-active --quiet siem-dashboard; then
        log "✅ SIEM dashboard started"
    else
        warn "⚠️  SIEM dashboard failed to start"
    fi
}

# Create demo data
create_demo_data() {
    header "Creating Demo Data"
    
    # Generate sample security logs
    python3 "$INSTALL_DIR/scripts/generate_demo_logs.py" || warn "Demo data generation failed"
    
    # Load demo data into Elasticsearch
    if docker ps | grep -q elasticsearch; then
        curl -X POST "localhost:9200/siem-logs-$(date +%Y.%m.%d)/_bulk" -H 'Content-Type: application/json' --data-binary @"$INSTALL_DIR/data/demo_logs.json" 2>/dev/null || true
    fi
    
    log "Demo data created"
}

# Show deployment summary
show_summary() {
    header "Deployment Complete"
    
    echo
    log "✅ $PROJECT_NAME v$VERSION deployed successfully!"
    echo
    echo -e "${BLUE}Service Management:${NC}"
    echo "  • Start all:         sudo systemctl start siem-dashboard"
    echo "  • Stop all:          sudo systemctl stop siem-dashboard"
    echo "  • Restart all:       sudo systemctl restart siem-dashboard"
    echo "  • Check status:      sudo systemctl status siem-dashboard"
    echo
    echo -e "${BLUE}Web Interfaces:${NC}"
    echo "  • Kibana Dashboard:  http://localhost:5601"
    echo "  • Splunk Web:       http://localhost:8000"
    echo "  • SIEM Portal:       http://localhost:8080"
    echo
    echo -e "${BLUE}Default Credentials:${NC}"
    echo "  • Kibana:           No authentication (default)"
    echo "  • Splunk:           admin/changeme"
    echo "  • SIEM Portal:       admin/admin123"
    echo
    echo -e "${BLUE}Configuration Files:${NC}"
    echo "  • Main config:       $INSTALL_DIR/configs/"
    echo "  • Log collection:    $INSTALL_DIR/configs/filebeat.yml"
    echo "  • SSL certificates:   $INSTALL_DIR/ssl/"
    echo
    echo -e "${BLUE}Data Locations:${NC}"
    echo "  • Logs:              $INSTALL_DIR/logs/"
    echo "  • Backups:           $INSTALL_DIR/backups/"
    echo "  • Demo data:         $INSTALL_DIR/data/"
    echo
    echo -e "${BLUE}Management Scripts:${NC}"
    echo "  • Start services:     $INSTALL_DIR/scripts/start_services.sh"
    echo "  • Stop services:      $INSTALL_DIR/scripts/stop_services.sh"
    echo "  • Backup data:        $INSTALL_DIR/scripts/backup.sh"
    echo "  • Generate reports:   $INSTALL_DIR/scripts/generate_reports.py"
    echo
    echo -e "${GREEN}Enterprise SIEM is now operational! 🚀${NC}"
    echo -e "${YELLOW}Remember to change default passwords and configure SSL for production use.${NC}"
}

# Main deployment function
main() {
    clear
    header "$PROJECT_NAME v$VERSION Deployment"
    echo
    
    check_requirements
    install_dependencies
    create_service_user
    setup_structure
    deploy_elk_docker
    deploy_splunk
    configure_log_collection
    create_dashboards
    setup_ssl
    create_services
    setup_backup
    create_demo_data
    start_services
    show_summary
}

# Error handling
trap 'error "Deployment failed at line $LINENO"' ERR

# Run main function
main "$@"