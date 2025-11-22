"""
TLS 1.3 服务器实现
使用 Python 标准库 ssl 模块，提供详细的调试信息
"""

import socket
import ssl
import threading
import json
from pathlib import Path
from typing import Optional, Dict, Any
from datetime import datetime


class TLS13Server:
    """TLS 1.3 服务器（使用标准库）"""
    
    def __init__(self, host: str = 'localhost', port: int = 8443, 
                 certfile: Optional[str] = None, keyfile: Optional[str] = None,
                 debug: bool = True):
        """
        初始化 TLS 1.3 服务器
        
        Args:
            host: 监听地址
            port: 监听端口
            certfile: 证书文件路径
            keyfile: 私钥文件路径
            debug: 是否启用调试模式
        """
        self.host = host
        self.port = port
        self.certfile = certfile
        self.keyfile = keyfile
        self.debug = debug
        self.server_socket: Optional[socket.socket] = None
        self.running = False
        
        # 调试信息存储
        self.debug_info: Dict[str, Any] = {}
        
    def _create_ssl_context(self) -> ssl.SSLContext:
        """创建 SSL 上下文"""
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        
        # 强制使用 TLS 1.3
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        
        # 如果有证书文件，加载它们
        if self.certfile and self.keyfile:
            context.load_cert_chain(self.certfile, self.keyfile)
            if self.debug:
                print(f"[OK] 已加载证书: {self.certfile}")
                print(f"[OK] 已加载私钥: {self.keyfile}")
        else:
            # 生成自签名证书（仅用于测试）
            if self.debug:
                print("[WARN] 未提供证书文件，将使用自签名证书（仅用于测试）")
        
        return context
    
    def _handle_client(self, client_socket: socket.socket, address: tuple):
        """处理客户端连接"""
        client_info = {
            'address': address,
            'connected_at': datetime.now().isoformat(),
            'handshake_info': {},
            'messages': []
        }
        
        try:
            if self.debug:
                print(f"\n{'='*70}")
                print(f"[连接] 新客户端连接: {address[0]}:{address[1]}")
                print(f"{'='*70}")
            
            # 创建 SSL 上下文
            context = self._create_ssl_context()
            
            # 包装为 SSL socket
            ssl_sock = context.wrap_socket(client_socket, server_side=True)
            
            # 执行握手
            if self.debug:
                print("\n[握手] 开始 TLS 1.3 握手...")
            
            ssl_sock.do_handshake()
            
            # 获取握手信息
            cipher = ssl_sock.cipher()
            version = ssl_sock.version()
            peer_cert = ssl_sock.getpeercert(binary_form=True)
            
            handshake_info = {
                'version': version,
                'cipher_suite': cipher[0] if cipher else None,
                'cipher_name': cipher[1] if cipher else None,
                'cipher_version': cipher[2] if cipher else None,
                'has_peer_cert': peer_cert is not None,
                'peer_cert_length': len(peer_cert) if peer_cert else 0
            }
            
            client_info['handshake_info'] = handshake_info
            
            if self.debug:
                print(f"\n[成功] TLS 1.3 握手成功!")
                print(f"   - 协议版本: {version}")
                print(f"   - 密码套件: {cipher[0] if cipher else 'N/A'}")
                print(f"   - 密码名称: {cipher[1] if cipher else 'N/A'}")
                print(f"   - 密码版本: {cipher[2] if cipher else 'N/A'}")
                if peer_cert:
                    print(f"   - 客户端证书: {len(peer_cert)} bytes")
            
            # 接收客户端消息
            if self.debug:
                print(f"\n[接收] 等待客户端消息...")
            
            while True:
                try:
                    data = ssl_sock.recv(4096)
                    if not data:
                        break
                    
                    message = {
                        'type': 'received',
                        'data': data.hex(),
                        'length': len(data),
                        'timestamp': datetime.now().isoformat()
                    }
                    client_info['messages'].append(message)
                    
                    if self.debug:
                        print(f"   📨 收到 {len(data)} bytes: {data[:100].hex()}...")
                    
                    # 尝试解析为 HTTP 请求
                    try:
                        http_text = data.decode('utf-8', errors='ignore')
                        if self.debug:
                            print(f"   📄 HTTP 请求内容:")
                            for line in http_text.split('\r\n')[:10]:
                                if line:
                                    print(f"      {line}")
                    except:
                        pass
                    
                    # 发送响应
                    response = self._generate_http_response(data)
                    ssl_sock.sendall(response)
                    
                    response_msg = {
                        'type': 'sent',
                        'data': response.hex(),
                        'length': len(response),
                        'timestamp': datetime.now().isoformat()
                    }
                    client_info['messages'].append(response_msg)
                    
                    if self.debug:
                        print(f"   [发送] 发送响应 {len(response)} bytes")
                    
                except ssl.SSLError as e:
                    if self.debug:
                        print(f"   [错误] SSL 错误: {e}")
                    break
                except Exception as e:
                    if self.debug:
                        print(f"   [错误] 错误: {e}")
                    break
            
        except Exception as e:
            if self.debug:
                print(f"\n[错误] 处理客户端时出错: {e}")
                import traceback
                traceback.print_exc()
            client_info['error'] = str(e)
        finally:
            try:
                ssl_sock.close()
            except:
                pass
            client_socket.close()
            
            if self.debug:
                print(f"\n[关闭] 客户端连接已关闭: {address[0]}:{address[1]}")
                print(f"{'='*70}\n")
            
            # 保存调试信息
            self.debug_info[f"{address[0]}:{address[1]}"] = client_info
    
    def _generate_http_response(self, request: bytes) -> bytes:
        """生成 HTTP 响应"""
        # 简单的 HTTP 响应
        response_body = """<!DOCTYPE html>
<html>
<head>
    <title>TLS 1.3 Server Response</title>
    <meta charset="utf-8">
</head>
<body>
    <h1>TLS 1.3 连接成功!</h1>
    <h2>服务器信息</h2>
    <ul>
        <li>协议版本: TLS 1.3</li>
        <li>连接时间: {}</li>
    </ul>
    <h2>请求信息</h2>
    <pre>{}</pre>
</body>
</html>""".format(
            datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            request.decode('utf-8', errors='ignore')[:500]
        )
        
        response = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(response_body.encode('utf-8'))}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode('utf-8') + response_body.encode('utf-8')
        
        return response
    
    def start(self):
        """启动服务器"""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        if self.debug:
            print("="*70)
            print("TLS 1.3 服务器启动")
            print("="*70)
            print(f"监听地址: {self.host}:{self.port}")
            print(f"TLS 版本: TLS 1.3 (强制)")
            if self.certfile:
                print(f"证书文件: {self.certfile}")
            else:
                print("[WARN] 使用自签名证书（仅用于测试）")
            print("="*70)
            print("\n等待客户端连接...\n")
        
        try:
            while self.running:
                client_socket, address = self.server_socket.accept()
                # 在新线程中处理客户端
                client_thread = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, address)
                )
                client_thread.daemon = True
                client_thread.start()
        except KeyboardInterrupt:
            if self.debug:
                print("\n\n[中断] 收到中断信号，正在关闭服务器...")
        finally:
            self.stop()
    
    def stop(self):
        """停止服务器"""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        if self.debug:
            print("[停止] 服务器已停止")
    
    def save_debug_info(self, filename: str = 'tls13_server_debug.json'):
        """保存调试信息到文件"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.debug_info, f, indent=2, ensure_ascii=False)
        print(f"[保存] 调试信息已保存到: {filename}")


def generate_test_certificate():
    """生成测试用的自签名证书"""
    import ipaddress
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from datetime import datetime, timedelta
    
    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 创建证书
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Test"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Test"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TLS 1.3 Test Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]),
        critical=False,
    ).sign(private_key, hashes.SHA256())
    
    # 保存证书和私钥
    cert_path = Path('tls13_test_server.crt')
    key_path = Path('tls13_test_server.key')
    
    with open(cert_path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    with open(key_path, 'wb') as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    print(f"[生成] 测试证书已生成:")
    print(f"   - 证书: {cert_path}")
    print(f"   - 私钥: {key_path}")
    
    return str(cert_path), str(key_path)


if __name__ == '__main__':
    import sys
    
    # 检查是否需要生成证书
    certfile = 'tls13_test_server.crt'
    keyfile = 'tls13_test_server.key'
    
    if not Path(certfile).exists() or not Path(keyfile).exists():
        print("生成测试证书...")
        certfile, keyfile = generate_test_certificate()
    
    # 启动服务器
    server = TLS13Server(
        host='localhost',
        port=8443,
        certfile=certfile,
        keyfile=keyfile,
        debug=True
    )
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n服务器已停止")
        server.save_debug_info()

