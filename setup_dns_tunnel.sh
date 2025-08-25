#!/bin/bash

# DNS Tunnel Server Setup Script
# This script sets up a QUIC over DNS tunnel server on your VPS

echo "🚀 Setting up QUIC over DNS Tunnel Server..."
echo "=============================================="

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "⚠️  This script needs to run as root for port 53"
    echo "   Run: sudo bash setup_dns_tunnel.sh"
    exit 1
fi

# Update system
echo "📦 Updating system packages..."
apt update && apt upgrade -y

# Install Python and dependencies
echo "🐍 Installing Python and dependencies..."
apt install -y python3 python3-pip python3-venv

# Install cryptography dependencies
echo "🔐 Installing cryptography dependencies..."
apt install -y build-essential libssl-dev libffi-dev python3-dev

# Create virtual environment
echo "🏗️  Creating Python virtual environment..."
python3 -m venv /opt/dns_tunnel
source /opt/dns_tunnel/bin/activate

# Install Python packages
echo "📚 Installing Python packages..."
pip install --upgrade pip
pip install -r requirements.txt

# Copy server files
echo "📁 Setting up server files..."
mkdir -p /opt/dns_tunnel/server
cp clean_dns_server.py /opt/dns_tunnel/server/
cp requirements.txt /opt/dns_tunnel/server/

# Set up the clean server (no need for sed replacements)
echo "🔧 Using clean DNS tunnel server..."

# Create systemd service
echo "⚙️  Creating systemd service..."
cat > /etc/systemd/system/dns-tunnel.service << EOF
[Unit]
Description=QUIC over DNS Tunnel Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/dns_tunnel/server
Environment=PATH=/opt/dns_tunnel/bin
ExecStart=/opt/dns_tunnel/bin/python3 clean_dns_server.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# Enable and start service
echo "🚀 Starting DNS tunnel service..."
systemctl daemon-reload
systemctl enable dns-tunnel
systemctl start dns-tunnel

# Check service status
echo "📊 Service status:"
systemctl status dns-tunnel --no-pager -l

# Create firewall rules
echo "🔥 Configuring firewall..."
ufw allow 53/udp
ufw allow 53/tcp

# Show connection info
echo ""
echo "✅ DNS Tunnel Server setup complete!"
echo "====================================="
echo "🌐 Server listening on: 0.0.0.0:53 (DNS)"
echo "🔐 Encryption key: quicvpn2024secretkey32byteslong!"
echo "🌍 Tunnel domain: tunnel.fastvpn.uk"
echo ""
echo "📱 Your Android app should connect to:"
echo "   Server: $(hostname -I | awk '{print $1}')"
echo "   Port: 53"
echo ""
echo "📋 Useful commands:"
echo "   Check status: systemctl status dns-tunnel"
echo "   View logs: journalctl -u dns-tunnel -f"
echo "   Stop service: systemctl stop dns-tunnel"
echo "   Start service: systemctl start dns-tunnel"
echo ""
echo "🔍 Testing the server:"
echo "   dig @$(hostname -I | awk '{print $1}') tunnel.fastvpn.uk TXT"
echo ""
