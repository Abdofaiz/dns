#!/usr/bin/env python3
"""
DNS Tunnel Server for QUIC over DNS
Receives QUIC packets encapsulated in DNS queries and responds with DNS responses
"""

import socket
import struct
import logging
import threading
import time
from typing import Dict, Optional, Tuple
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class DnsTunnelServer:
    def __init__(self, host: str = '0.0.0.0', port: int = 53, encryption_key: str = "quicvpn2024secretkey32byteslong!"):
        self.host = host
        self.port = port
        self.encryption_key = encryption_key.encode()
        self.socket = None
        self.running = False
        self.connections: Dict[int, Dict] = {}
        self.connection_counter = 0
        
        # DNS constants
        self.DNS_QUERY_TYPE = 16  # TXT record
        self.DNS_CLASS_IN = 1
        
        logger.info(f"DNS Tunnel Server initialized on {host}:{port}")
    
    def start(self):
        """Start the DNS tunnel server"""
        try:
            # Create UDP socket
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind((self.host, self.port))
            
            self.running = True
            logger.info(f"DNS Tunnel Server started on {self.host}:{self.port}")
            logger.info("Waiting for DNS queries with QUIC packets...")
            
            # Start connection cleanup thread
            cleanup_thread = threading.Thread(target=self._cleanup_connections, daemon=True)
            cleanup_thread.start()
            
            # Main receive loop
            while self.running:
                try:
                    data, addr = self.socket.recvfrom(1024)
                    if data:
                        # Handle DNS query in separate thread
                        client_thread = threading.Thread(
                            target=self._handle_dns_query,
                            args=(data, addr),
                            daemon=True
                        )
                        client_thread.start()
                        
                except socket.error as e:
                    if self.running:
                        logger.error(f"Socket error: {e}")
                    break
                    
        except Exception as e:
            logger.error(f"Failed to start DNS tunnel server: {e}")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the DNS tunnel server"""
        self.running = False
        if self.socket:
            self.socket.close()
        logger.info("DNS Tunnel Server stopped")
    
    def _handle_dns_query(self, data: bytes, addr: Tuple[str, int]):
        """Handle incoming DNS query"""
        try:
            # Parse DNS query
            dns_query = self._parse_dns_query(data)
            if not dns_query:
                return
            
            transaction_id, query_data = dns_query
            
            # Extract QUIC packet from DNS query
            quic_packet = self._extract_quic_from_dns(query_data)
            if not quic_packet:
                logger.warning(f"Invalid QUIC packet from {addr}")
                return
            
            # Process QUIC packet
            response_packet = self._process_quic_packet(quic_packet, addr)
            if response_packet:
                # Create DNS response
                dns_response = self._create_dns_response(transaction_id, response_packet)
                self.socket.sendto(dns_response, addr)
                
        except Exception as e:
            logger.error(f"Error handling DNS query from {addr}: {e}")
    
    def _parse_dns_query(self, data: bytes) -> Optional[Tuple[int, str]]:
        """Parse DNS query and extract transaction ID and query data"""
        try:
            if len(data) < 12:
                return None
            
            # Parse DNS header
            transaction_id = struct.unpack('!H', data[0:2])[0]
            
            # Skip to question section
            offset = 12
            
            # Skip domain name
            while offset < len(data) and data[offset] != 0:
                offset += data[offset] + 1
            offset += 1  # Skip null terminator
            
            # Skip QTYPE and QCLASS
            if offset + 4 > len(data):
                return None
            offset += 4
            
            # Extract query data
            if offset < len(data):
                query_data = data[offset:].decode('utf-8', errors='ignore')
                return transaction_id, query_data
            
            return None
            
        except Exception as e:
            logger.error(f"Failed to parse DNS query: {e}")
            return None
    
    def _extract_quic_from_dns(self, query_data: str) -> Optional[bytes]:
        """Extract QUIC packet from DNS query data"""
        try:
            # Decode from DNS format
            decoded_data = self._decode_from_dns(query_data)
            if not decoded_data:
                return None
            
            # Decrypt packet
            decrypted_packet = self._decrypt_packet(decoded_data)
            return decrypted_packet
            
        except Exception as e:
            logger.error(f"Failed to extract QUIC from DNS: {e}")
            return None
    
    def _decode_from_dns(self, encoded: str) -> Optional[bytes]:
        """Decode data from DNS format"""
        try:
            chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
            result = bytearray()
            
            i = 0
            while i < len(encoded):
                if i + 3 >= len(encoded):
                    break
                
                c1 = chars.find(encoded[i])
                c2 = chars.find(encoded[i + 1])
                c3 = chars.find(encoded[i + 2])
                c4 = chars.find(encoded[i + 3])
                
                if c1 == -1 or c2 == -1 or c3 == -1 or c4 == -1:
                    break
                
                result.append((c1 << 2) | (c2 >> 4))
                result.append(((c2 & 15) << 4) | (c3 >> 2))
                result.append(((c3 & 3) << 6) | c4)
                
                i += 4
            
            return bytes(result)
            
        except Exception as e:
            logger.error(f"DNS decoding failed: {e}")
            return None
    
    def _decrypt_packet(self, encrypted_data: bytes) -> Optional[bytes]:
        """Decrypt packet using AES"""
        try:
            if len(encrypted_data) < 16:
                return encrypted_data
            
            # Extract IV and encrypted data
            iv = encrypted_data[:16]
            encrypted = encrypted_data[16:]
            
            # Create cipher
            cipher = Cipher(
                algorithms.AES(self.encryption_key),
                modes.CBC(iv),
                backend=default_backend()
            )
            decryptor = cipher.decryptor()
            
            # Decrypt
            decrypted = decryptor.update(encrypted) + decryptor.finalize()
            
            # Remove padding
            padding_length = decrypted[-1]
            if padding_length < 16:
                decrypted = decrypted[:-padding_length]
            
            return decrypted
            
        except Exception as e:
            logger.error(f"Decryption failed: {e}")
            return encrypted_data
    
    def _process_quic_packet(self, quic_packet: bytes, addr: Tuple[str, int]) -> Optional[bytes]:
        """Process QUIC packet and generate response"""
        try:
            if len(quic_packet) < 16:
                return None
            
            # Parse QUIC header
            connection_id = struct.unpack('!Q', quic_packet[0:8])[0]
            packet_number = struct.unpack('!Q', quic_packet[8:16])[0]
            
            # Extract payload
            payload = quic_packet[16:]
            
            # Check if this is a new connection
            if connection_id not in self.connections:
                self.connections[connection_id] = {
                    'addr': addr,
                    'created': time.time(),
                    'packet_count': 0
                }
                logger.info(f"New QUIC connection {connection_id} from {addr}")
            
            self.connections[connection_id]['packet_count'] += 1
            
            # Process based on payload type
            if payload.startswith(b'QUIC_DNS_TUNNEL_INIT'):
                logger.info(f"Connection {connection_id} initialized")
                return self._create_initial_response(connection_id, packet_number)
            
            elif payload.startswith(b'QUIC_DNS_DISC'):
                logger.info(f"Connection {connection_id} disconnecting")
                if connection_id in self.connections:
                    del self.connections[connection_id]
                return self._create_disconnect_response(connection_id, packet_number)
            
            elif payload.startswith(b'PING'):
                logger.debug(f"Ping packet from {connection_id}")
                return self._create_ping_response(connection_id, packet_number)
            
            else:
                # Regular data packet - echo back with acknowledgment
                logger.debug(f"Data packet from {connection_id}: {len(payload)} bytes")
                return self._create_data_response(connection_id, packet_number, payload)
                
        except Exception as e:
            logger.error(f"Error processing QUIC packet: {e}")
            return None
    
    def _create_initial_response(self, connection_id: int, packet_number: int) -> bytes:
        """Create initial response packet"""
        buffer = struct.pack('!QQ', connection_id, packet_number + 1)
        response_data = b'QUIC_DNS_TUNNEL_ACK'
        buffer += response_data
        buffer += b'\x00' * (32 - len(response_data))  # Pad to 32 bytes
        
        # Encrypt response
        encrypted_response = self._encrypt_packet(buffer)
        
        return encrypted_response
    
    def _create_disconnect_response(self, connection_id: int, packet_number: int) -> bytes:
        """Create disconnect response packet"""
        buffer = struct.pack('!QQ', connection_id, packet_number + 1)
        response_data = b'QUIC_DNS_DISC_ACK'
        buffer += response_data
        buffer += b'\x00' * (16 - len(response_data))  # Pad to 16 bytes
        
        # Encrypt response
        encrypted_response = self._encrypt_packet(buffer)
        
        return encrypted_response

    def _create_ping_response(self, connection_id: int, packet_number: int) -> bytes:
        """Create ping response packet"""
        buffer = struct.pack('!QQ', connection_id, packet_number + 1)
        response_data = b'PONG'
        buffer += response_data
        buffer += b'\x00' * (8 - len(response_data))  # Pad to 8 bytes
        
        # Encrypt response
        encrypted_response = self._encrypt_packet(buffer)
        
        return encrypted_response
    
    def _create_data_response(self, connection_id: int, packet_number: int, data: bytes) -> bytes:
        """Create data response packet"""
        buffer = struct.pack('!QQ', connection_id, packet_number + 1)
        buffer += b'ACK:'
        buffer += data[:100]  # Limit response size
        
        # Encrypt response
        encrypted_response = self._encrypt_packet(buffer)
        
        return encrypted_response
    
    def _encrypt_packet(self, packet: bytes) -> bytes:
        """Encrypt packet using AES"""
        try:
            # Generate IV
            iv = os.urandom(16)
            
            # Create cipher
            cipher = Cipher(
                algorithms.AES(self.encryption_key),
                modes.CBC(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()
            
            # Add padding
            padding_length = 16 - (len(packet) % 16)
            padded_packet = packet + bytes([padding_length] * padding_length)
            
            # Encrypt
            encrypted = encryptor.update(padded_packet) + encryptor.finalize()
            
            # Return IV + encrypted data
            return iv + encrypted
            
        except Exception as e:
            logger.error(f"Encryption failed: {e}")
            return packet
    
    def _create_dns_response(self, transaction_id: int, response_data: bytes) -> bytes:
        """Create DNS response packet"""
        try:
            # Encode response data for DNS
            encoded_response = self._encode_for_dns(response_data)
            
            # Create DNS response
            buffer = bytearray()
            
            # DNS header
            buffer.extend(struct.pack('!H', transaction_id))  # Transaction ID
            buffer.extend(struct.pack('!H', 0x8180))          # Flags (response, authoritative)
            buffer.extend(struct.pack('!H', 1))               # Questions
            buffer.extend(struct.pack('!H', 1))               # Answer RRs
            buffer.extend(struct.pack('!H', 0))               # Authority RRs
            buffer.extend(struct.pack('!H', 0))               # Additional RRs
            
            # Question section (echo back)
            buffer.extend(b'\x06tunnel\x06fastvpn\x02uk\x00')  # tunnel.fastvpn.uk
            buffer.extend(struct.pack('!H', self.DNS_QUERY_TYPE))  # QTYPE (TXT)
            buffer.extend(struct.pack('!H', self.DNS_CLASS_IN))    # QCLASS (IN)
            
            # Answer section
            buffer.extend(b'\xc0\x0c')  # Compressed name pointer
            buffer.extend(struct.pack('!H', self.DNS_QUERY_TYPE))  # TYPE (TXT)
            buffer.extend(struct.pack('!H', self.DNS_CLASS_IN))    # CLASS (IN)
            buffer.extend(struct.pack('!I', 300))                  # TTL (5 minutes)
            
            # RDATA
            rdata = encoded_response.encode('utf-8')
            buffer.extend(struct.pack('!H', len(rdata)))           # RDLENGTH
            buffer.extend(rdata)                                   # RDATA
            
            return bytes(buffer)
            
        except Exception as e:
            logger.error(f"Failed to create DNS response: {e}")
            return b''
    
    def _encode_for_dns(self, data: bytes) -> str:
        """Encode data for DNS transmission"""
        chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
        result = ""
        
        i = 0
        while i < len(data):
            b1 = data[i] if i < len(data) else 0
            b2 = data[i + 1] if i + 1 < len(data) else 0
            b3 = data[i + 2] if i + 2 < len(data) else 0
            
            result += chars[b1 >> 2]
            result += chars[((b1 & 3) << 4) | (b2 >> 4)]
            result += chars[((b2 & 15) << 2) | (b3 >> 6)]
            result += chars[b3 & 63]
            
            i += 3
        
        return result
    
    def _cleanup_connections(self):
        """Clean up old connections"""
        while self.running:
            try:
                current_time = time.time()
                expired_connections = []
                
                for conn_id, conn_info in self.connections.items():
                    if current_time - conn_info['created'] > 300:  # 5 minutes
                        expired_connections.append(conn_id)
                
                for conn_id in expired_connections:
                    del self.connections[conn_id]
                    logger.info(f"Cleaned up expired connection {conn_id}")
                
                time.sleep(60)  # Check every minute
                
            except Exception as e:
                logger.error(f"Error in connection cleanup: {e}")
                time.sleep(60)

def main():
    """Main function to run the DNS tunnel server"""
    print("🚀 Starting QUIC over DNS Tunnel Server...")
    print("This server will receive QUIC packets encapsulated in DNS queries")
    print("and respond with DNS responses containing QUIC data.")
    print()
    
    # Check if running as root (required for port 53)
    if os.geteuid() != 0:
        print("⚠️  Warning: This server needs to bind to port 53 (DNS)")
        print("   You may need to run with sudo for port 53")
        print("   Or use a different port (e.g., 5353)")
        print()
    
    try:
        # Create and start server
        server = DnsTunnelServer(
            host='0.0.0.0',
            port=53,  # Standard DNS port
            encryption_key="quicvpn2024secretkey32byteslong!"
        )
        
        print("✅ Server created successfully")
        print("📡 Listening on 0.0.0.0:53")
        print("🔐 Encryption key: quicvpn2024secretkey32byteslong!")
        print("🌐 Tunnel domain: tunnel.fastvpn.uk")
        print("🌐 Your Android app should connect to this server")
        print()
        print("Press Ctrl+C to stop the server")
        print()
        
        # Start server
        server.start()
        
    except KeyboardInterrupt:
        print("\n🛑 Server stopped by user")
    except Exception as e:
        print(f"❌ Failed to start server: {e}")
        print("\n💡 Try running with sudo if using port 53:")
        print("   sudo python3 dns_tunnel_server.py")

if __name__ == "__main__":
    main()
