#!/usr/bin/env python3
"""
Simple QUIC Server for Testing Android QUIC VPN Client
This server will respond to QUIC Initial packets and establish connections
"""

import socket
import struct
import threading
import time
import logging
from typing import Dict, Optional

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class QuicServer:
    def __init__(self, host: str = '0.0.0.0', port: int = 9000):
        self.host = host
        self.port = port
        self.socket = None
        self.connections: Dict[bytes, 'QuicConnection'] = {}
        self.running = False
        
        # QUIC Constants
        self.QUIC_VERSION = 0x00000001  # QUIC v1
        self.MAX_PACKET_SIZE = 1400
        
    def start(self):
        """Start the QUIC server"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind((self.host, self.port))
            
            self.running = True
            logger.info(f"QUIC Server started on {self.host}:{self.port}")
            
            # Start listening for connections
            while self.running:
                try:
                    data, addr = self.socket.recvfrom(self.MAX_PACKET_SIZE)
                    if data:
                        self.handle_packet(data, addr)
                except Exception as e:
                    if self.running:
                        logger.error(f"Error receiving packet: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to start QUIC server: {e}")
        finally:
            self.stop()
    
    def handle_packet(self, data: bytes, addr: tuple):
        """Handle incoming QUIC packet"""
        try:
            if len(data) < 20:  # Minimum QUIC header size
                return
                
            # Parse QUIC header
            version = struct.unpack('>I', data[0:4])[0]
            connection_id = data[4:12]
            packet_number = struct.unpack('>I', data[12:16])[0]
            
            logger.info(f"Received QUIC packet from {addr}: version={version}, conn_id={connection_id.hex()}, pkt_num={packet_number}")
            
            # Check if this is a new connection
            if connection_id not in self.connections:
                if version == self.QUIC_VERSION:
                    self.connections[connection_id] = QuicConnection(connection_id, addr, self.socket)
                    logger.info(f"New QUIC connection established: {connection_id.hex()}")
                else:
                    logger.warning(f"Unsupported QUIC version: {version}")
                    return
            
            # Handle packet through connection
            connection = self.connections[connection_id]
            connection.handle_packet(data, addr)
            
        except Exception as e:
            logger.error(f"Error handling packet: {e}")
    
    def stop(self):
        """Stop the QUIC server"""
        self.running = False
        
        # Close all connections
        for conn in self.connections.values():
            conn.close()
        self.connections.clear()
        
        # Close socket
        if self.socket:
            self.socket.close()
            self.socket = None
            
        logger.info("QUIC Server stopped")

class QuicConnection:
    def __init__(self, connection_id: bytes, client_addr: tuple, socket: socket.socket):
        self.connection_id = connection_id
        self.client_addr = client_addr
        self.socket = socket
        self.state = 'INITIAL'
        self.packet_number = 0
        
    def handle_packet(self, data: bytes, addr: tuple):
        """Handle packet for this connection"""
        try:
            if len(data) < 16:
                return
                
            # Extract frame type (simplified)
            if len(data) >= 17:
                frame_type = data[16]
                
                if frame_type == 0x06:  # CRYPTO frame
                    self.handle_crypto_frame(data, addr)
                elif frame_type == 0x08:  # STREAM frame
                    self.handle_stream_frame(data, addr)
                elif frame_type == 0x01:  # HANDSHAKE_DONE
                    self.handle_handshake_done(data, addr)
                else:
                    logger.info(f"Unknown frame type: {frame_type}")
                    
        except Exception as e:
            logger.error(f"Error handling packet in connection: {e}")
    
    def handle_crypto_frame(self, data: bytes, addr: tuple):
        """Handle CRYPTO frame (simplified TLS handshake)"""
        logger.info(f"Handling CRYPTO frame for connection {self.connection_id.hex()}")
        
        # Send Server Hello response
        self.send_server_hello(addr)
        
    def handle_stream_frame(self, data: bytes, addr: tuple):
        """Handle STREAM frame (data transfer)"""
        logger.info(f"Handling STREAM frame for connection {self.connection_id.hex()}")
        
        # Echo back the data (for testing)
        self.send_stream_response(data, addr)
        
    def handle_handshake_done(self, data: bytes, addr: tuple):
        """Handle HANDSHAKE_DONE frame"""
        logger.info(f"Handshake completed for connection {self.connection_id.hex()}")
        self.state = 'CONNECTED'
        
    def send_server_hello(self, addr: tuple):
        """Send Server Hello response"""
        try:
            # Build Server Hello packet
            packet = self.build_server_hello()
            
            # Send response
            self.socket.sendto(packet, addr)
            logger.info(f"Server Hello sent to {addr}")
            
        except Exception as e:
            logger.error(f"Failed to send Server Hello: {e}")
    
    def build_server_hello(self) -> bytes:
        """Build Server Hello packet"""
        packet = bytearray()
        
        # QUIC Header
        packet.extend(struct.pack('>I', self.QUIC_VERSION))  # Version
        packet.extend(self.connection_id)                    # Connection ID
        packet.extend(struct.pack('>I', self.packet_number)) # Packet Number
        self.packet_number += 1
        
        # CRYPTO Frame (Server Hello)
        packet.append(0x06)  # Frame Type: CRYPTO
        packet.extend(struct.pack('>I', 0))  # Offset
        packet.extend(struct.pack('>I', 0))  # Length
        packet.append(0x00)  # Crypto Data (empty for now)
        
        return bytes(packet)
    
    def send_stream_response(self, original_data: bytes, addr: tuple):
        """Send stream response (echo back)"""
        try:
            # Build response packet
            packet = self.build_stream_response(original_data)
            
            # Send response
            self.socket.sendto(packet, addr)
            logger.info(f"Stream response sent to {addr}")
            
        except Exception as e:
            logger.error(f"Failed to send stream response: {e}")
    
    def build_stream_response(self, original_data: bytes) -> bytes:
        """Build stream response packet"""
        packet = bytearray()
        
        # QUIC Header
        packet.extend(struct.pack('>I', self.QUIC_VERSION))  # Version
        packet.extend(self.connection_id)                    # Connection ID
        packet.extend(struct.pack('>I', self.packet_number)) # Packet Number
        self.packet_number += 1
        
        # STREAM Frame (response)
        packet.append(0x08)  # Frame Type: STREAM
        packet.extend(struct.pack('>Q', 1))  # Stream ID
        packet.extend(struct.pack('>I', 0))  # Offset
        packet.extend(struct.pack('>I', len(original_data)))  # Length
        packet.extend(original_data)  # Data
        
        return bytes(packet)
    
    def close(self):
        """Close this connection"""
        self.state = 'CLOSED'
        logger.info(f"Connection {self.connection_id.hex()} closed")

def main():
    """Main function to run the QUIC server"""
    print("Starting QUIC Server for Android VPN Testing...")
    print("Server will listen on 0.0.0.0:9000")
    print("Your Android app should connect to this server")
    print("Press Ctrl+C to stop the server")
    print()
    
    server = QuicServer()
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nStopping server...")
        server.stop()
        print("Server stopped")

if __name__ == "__main__":
    main()
