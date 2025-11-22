"""
增强版 TLS 1.3 客户端
提供详细的握手过程调试信息
"""

import sys
from pathlib import Path

# 确保可以导入 tls13_client
current_dir = Path(__file__).parent
sys.path.insert(0, str(current_dir))

from tls13_client import TLS13Client
from tls_constants import (
    HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS,
    HANDSHAKE_TYPE_CERTIFICATE,
    HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
    HANDSHAKE_TYPE_FINISHED
)


class TLS13ClientEnhanced(TLS13Client):
    """增强版 TLS 1.3 客户端，提供详细的调试信息"""
    
    def __init__(self, hostname: str, port: int = 443, verbose: bool = True):
        """
        初始化增强版客户端
        
        Args:
            hostname: 服务器主机名
            port: 服务器端口
            verbose: 是否显示详细调试信息
        """
        super().__init__(hostname, port)
        self.verbose = verbose
        self.handshake_steps = []
        # 定义支持的密码套件（与父类 send_client_hello 中使用的保持一致）
        self.supported_cipher_suites = [
            'TLS_AES_256_GCM_SHA384',
            'TLS_CHACHA20_POLY1305_SHA256',
            'TLS_AES_128_GCM_SHA256'
        ]
        
    def _log_step(self, step_name: str, details: dict = None):
        """记录握手步骤"""
        step_info = {
            'step': step_name,
            'details': details or {}
        }
        self.handshake_steps.append(step_info)
        
        if self.verbose:
            print(f"\n{'='*70}")
            print(f"[步骤] {step_name}")
            print(f"{'='*70}")
            if details:
                for key, value in details.items():
                    if isinstance(value, bytes):
                        if len(value) <= 64:
                            print(f"   {key}: {value.hex()}")
                        else:
                            print(f"   {key}: {value.hex()[:64]}... (长度: {len(value)} bytes)")
                    else:
                        print(f"   {key}: {value}")
    
    def connect(self):
        """建立 TCP 连接（增强版）"""
        self._log_step("1. TCP 连接建立", {
            'hostname': self.hostname,
            'port': self.port
        })
        super().connect()
        
    def send_client_hello(self):
        """发送 ClientHello（增强版）"""
        self._log_step("2. 发送 ClientHello", {
            'client_random': self.client_random.hex() if self.client_random else None,
            'supported_cipher_suites': list(self.supported_cipher_suites),
            'supported_groups': list(self.client_key_shares.keys())
        })
        
        super().send_client_hello()
        
        # 记录 ClientHello 详细信息
        if self.verbose:
            print(f"\n   [ClientHello] 详细信息:")
            print(f"      - 长度: {len(self.transcript.messages)} bytes")
            print(f"      - Client Random: {self.client_random.hex()}")
            print(f"      - 支持的密码套件数量: {len(self.supported_cipher_suites)}")
            print(f"      - Key Shares:")
            for group_name, key_share in self.client_key_shares.items():
                print(f"        * {group_name}:")
                print(f"          - 公钥: {key_share['public'].hex()[:64]}...")
                print(f"          - 私钥长度: {len(key_share['private'])} bytes")
    
    def recv_server_hello(self):
        """接收 ServerHello（增强版）"""
        self._log_step("3. 接收 ServerHello")
        
        sh_data = super().recv_server_hello()  # 返回字典
        
        # 使用保存的 ServerHello 字节
        server_hello = self.last_server_hello
        
        # 记录 ServerHello 详细信息
        if self.verbose:
            print(f"\n   [ServerHello] 详细信息:")
            print(f"      - 长度: {len(server_hello)} bytes")
            print(f"      - Server Random: {self.server_random.hex()}")
            print(f"      - 选择的密码套件: 0x{self.cipher_suite:04x}")
            print(f"      - 选择的密钥交换组: {self.selected_group}")
            print(f"      - Server Public Key: {self.server_public_key.hex()[:64]}...")
            print(f"      - Server Public Key 长度: {len(self.server_public_key)} bytes")
        
        self._log_step("3.1 ServerHello 解析完成", {
            'server_random': self.server_random.hex(),
            'cipher_suite': f"0x{self.cipher_suite:04x}",
            'selected_group': self.selected_group,
            'server_public_key_length': len(self.server_public_key)
        })
        
        return server_hello
    
    def compute_shared_secret(self):
        """计算共享密钥（增强版）"""
        self._log_step("4. 计算共享密钥")
        
        shared_secret = super().compute_shared_secret()
        
        if self.verbose:
            print(f"\n   [密钥交换] 详细信息:")
            print(f"      - 选择的组: {self.selected_group}")
            if self.selected_group in self.client_key_shares:
                client_share = self.client_key_shares[self.selected_group]
                print(f"      - Client Private Key: {client_share['private'].hex()[:64]}...")
                print(f"      - Client Public Key: {client_share['public'].hex()[:64]}...")
            print(f"      - Server Public Key: {self.server_public_key.hex()[:64]}...")
            print(f"      - Shared Secret: {shared_secret.hex()[:64]}...")
            print(f"      - Shared Secret 长度: {len(shared_secret)} bytes")
        
        self._log_step("4.1 共享密钥计算完成", {
            'shared_secret_length': len(shared_secret),
            'shared_secret_preview': shared_secret.hex()[:64] + "..."
        })
        
        return shared_secret
    
    def derive_handshake_keys(self):
        """派生握手密钥（增强版）"""
        self._log_step("5. 派生握手密钥")
        
        # 确保 handshake_secret 已计算
        if self.handshake_secret is None:
            from tls_hkdf import derive_handshake_secret
            shared_secret = self.compute_shared_secret()
            _, _, self.handshake_secret = derive_handshake_secret(
                shared_secret, 
                hash_algorithm=self.hash_algorithm
            )
        
        super().derive_handshake_keys()
        
        if self.verbose:
            print(f"\n   [密钥派生] 详细信息:")
            print(f"      - Hash Algorithm: {self.hash_algorithm}")
            print(f"      - Handshake Secret: {self.handshake_secret.hex()[:64]}...")
            print(f"      - Transcript Hash: {self.transcript.get_hash().hex()[:64]}...")
            print(f"      - Transcript 长度: {self.transcript.get_length()} bytes")
            print(f"\n   [Handshake Traffic Secrets]:")
            print(f"      - Client Handshake Traffic Secret:")
            print(f"        {self.client_handshake_traffic_secret.hex()[:64]}...")
            print(f"      - Server Handshake Traffic Secret:")
            print(f"        {self.server_handshake_traffic_secret.hex()[:64]}...")
            print(f"\n   [Handshake Keys & IVs]:")
            print(f"      - Client Handshake Key: {self.client_handshake_key.hex()[:64]}...")
            print(f"      - Client Handshake IV: {self.client_handshake_iv.hex()}")
            print(f"      - Server Handshake Key: {self.server_handshake_key.hex()[:64]}...")
            print(f"      - Server Handshake IV: {self.server_handshake_iv.hex()}")
        
        self._log_step("5.1 握手密钥派生完成", {
            'handshake_secret_length': len(self.handshake_secret),
            'client_handshake_key_length': len(self.client_handshake_key),
            'server_handshake_key_length': len(self.server_handshake_key)
        })
    
    def recv_encrypted_handshake_messages(self):
        """接收加密的握手消息（增强版）"""
        if self.verbose:
            print(f"\n   [接收] 接收加密的握手消息...")
        
        messages = super().recv_encrypted_handshake_messages()
        
        if self.verbose:
            print(f"      - 收到 {len(messages)} 个握手消息")
            for msg_type, msg_data, body in messages:
                msg_type_name = {
                    HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS: "EncryptedExtensions",
                    HANDSHAKE_TYPE_CERTIFICATE: "Certificate",
                    HANDSHAKE_TYPE_CERTIFICATE_VERIFY: "CertificateVerify",
                    HANDSHAKE_TYPE_FINISHED: "Finished"
                }.get(msg_type, f"Unknown({msg_type})")
                print(f"        * {msg_type_name}: {len(body)} bytes")
        
        return messages
    
    def send_client_finished(self):
        """发送 Client Finished（增强版）"""
        self._log_step("6. 发送 Client Finished")
        super().send_finished()
    
    def derive_application_keys(self):
        """派生应用密钥（增强版）"""
        self._log_step("7. 派生应用密钥")
        super().derive_application_keys()
        
        if self.verbose:
            print(f"\n   [应用密钥] 详细信息:")
            print(f"      - Master Secret: {self.master_secret.hex()[:64]}...")
            print(f"      - Client Application Traffic Secret:")
            print(f"        {self.client_application_traffic_secret.hex()[:64]}...")
            print(f"      - Server Application Traffic Secret:")
            print(f"        {self.server_application_traffic_secret.hex()[:64]}...")
            print(f"\n   [Application Keys & IVs]:")
            print(f"      - Client Application Key: {self.client_application_key.hex()[:64]}...")
            print(f"      - Client Application IV: {self.client_application_iv.hex()}")
            print(f"      - Server Application Key: {self.server_application_key.hex()[:64]}...")
            print(f"      - Server Application IV: {self.server_application_iv.hex()}")
        
        self._log_step("7.1 应用密钥派生完成", {
            'master_secret_length': len(self.master_secret),
            'client_application_key_length': len(self.client_application_key),
            'server_application_key_length': len(self.server_application_key)
        })
    
    def handshake(self):
        """执行完整的 TLS 1.3 握手（增强版）"""
        if self.verbose:
            print("\n" + "="*70)
            print("TLS 1.3 握手开始")
            print("="*70)
            print(f"目标服务器: {self.hostname}:{self.port}")
            print("="*70)
        
        try:
            # 1. 建立 TCP 连接
            self.connect()
            
            # 2. 发送 ClientHello
            self.send_client_hello()
            
            # 3. 接收 ServerHello
            self.recv_server_hello()
            
            # 4. 计算共享密钥并派生 Handshake Secret
            shared_secret = self.compute_shared_secret()
            from tls_hkdf import derive_handshake_secret
            _, _, self.handshake_secret = derive_handshake_secret(
                shared_secret,
                hash_algorithm=self.hash_algorithm
            )
            
            # 5. 派生握手密钥
            self.derive_handshake_keys()
            
            # 6. 接收加密的握手消息
            print("\n接收加密的握手消息...")
            server_finished_received = False
            
            while not server_finished_received:
                handshake_messages = self.recv_encrypted_handshake_messages()
                
                for handshake_type, handshake_msg, body in handshake_messages:
                    if handshake_type == HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS:
                        self.transcript.add_message(handshake_msg)
                        if self.verbose:
                            print(f"[OK] EncryptedExtensions 已接收 ({len(body)} bytes)")
                    elif handshake_type == HANDSHAKE_TYPE_CERTIFICATE:
                        self.transcript.add_message(handshake_msg)
                        if self.verbose:
                            print(f"[OK] Certificate 已接收 ({len(body)} bytes)")
                            print(f"  - 证书数量: {len(self.server_certificates)}")
                    elif handshake_type == HANDSHAKE_TYPE_CERTIFICATE_VERIFY:
                        self.transcript.add_message(handshake_msg)
                        if self.verbose:
                            print(f"[OK] CertificateVerify 已接收 ({len(body)} bytes)")
                    elif handshake_type == HANDSHAKE_TYPE_FINISHED:
                        self.transcript.add_message(handshake_msg)
                        if self.verbose:
                            print(f"[OK] Server Finished 已接收 ({len(body)} bytes)")
                        # 验证 Server Finished
                        self.verify_server_finished(body)
                        server_finished_received = True
                        break
            
            # 7. 发送 Client Finished
            self.send_client_finished()
            
            # 8. 派生应用密钥
            self.derive_application_keys()
            
            if self.verbose:
                print("\n" + "="*70)
                print("[成功] TLS 1.3 握手完成!")
                print("="*70)
                print(f"\n[握手摘要]:")
                print(f"   - 协议版本: TLS 1.3")
                print(f"   - 密码套件: 0x{self.cipher_suite:04x}")
                print(f"   - 密钥交换组: {self.selected_group}")
                print(f"   - 哈希算法: {self.hash_algorithm}")
                print(f"   - Transcript 总长度: {self.transcript.get_length()} bytes")
                print(f"   - 证书链长度: {len(self.server_certificates)}")
                print("="*70)
        
        except Exception as e:
            if self.verbose:
                print("\n" + "="*70)
                print(f"[失败] TLS 1.3 握手失败: {e}")
                print("="*70)
                import traceback
                traceback.print_exc()
            raise
    
    def print_handshake_summary(self):
        """打印握手摘要"""
        print("\n" + "="*70)
        print("TLS 1.3 握手详细摘要")
        print("="*70)
        
        print("\n1. 随机数:")
        print(f"   - Client Random: {self.client_random.hex()}")
        print(f"   - Server Random: {self.server_random.hex()}")
        
        print("\n2. 密钥交换:")
        print(f"   - 选择的组: {self.selected_group}")
        if self.selected_group in self.client_key_shares:
            client_share = self.client_key_shares[self.selected_group]
            print(f"   - Client Private Key: {client_share['private'].hex()[:64]}...")
            print(f"   - Client Public Key: {client_share['public'].hex()[:64]}...")
        print(f"   - Server Public Key: {self.server_public_key.hex()[:64]}...")
        
        print("\n3. 密码套件:")
        cipher_suite_names = {
            0x1301: "TLS_AES_128_GCM_SHA256",
            0x1302: "TLS_AES_256_GCM_SHA384",
            0x1303: "TLS_CHACHA20_POLY1305_SHA256"
        }
        cipher_name = cipher_suite_names.get(self.cipher_suite, f"Unknown(0x{self.cipher_suite:04x})")
        print(f"   - 密码套件: {cipher_name} (0x{self.cipher_suite:04x})")
        print(f"   - 哈希算法: {self.hash_algorithm}")
        
        print("\n4. 密钥派生:")
        if self.handshake_secret:
            print(f"   - Handshake Secret: {self.handshake_secret.hex()[:64]}...")
        if self.client_handshake_traffic_secret:
            print(f"   - Client Handshake Traffic Secret: {self.client_handshake_traffic_secret.hex()[:64]}...")
        if self.server_handshake_traffic_secret:
            print(f"   - Server Handshake Traffic Secret: {self.server_handshake_traffic_secret.hex()[:64]}...")
        if self.master_secret:
            print(f"   - Master Secret: {self.master_secret.hex()[:64]}...")
        
        print("\n5. 加密密钥和 IV:")
        if self.client_handshake_key:
            print(f"   - Client Handshake Key: {self.client_handshake_key.hex()[:64]}...")
        if self.client_handshake_iv:
            print(f"   - Client Handshake IV: {self.client_handshake_iv.hex()}")
        if self.server_handshake_key:
            print(f"   - Server Handshake Key: {self.server_handshake_key.hex()[:64]}...")
        if self.server_handshake_iv:
            print(f"   - Server Handshake IV: {self.server_handshake_iv.hex()}")
        
        print("\n6. Transcript Hash:")
        transcript_hash = self.transcript.get_hash()
        print(f"   - Transcript Hash ({self.hash_algorithm}): {transcript_hash.hex()}")
        print(f"   - Transcript 总长度: {self.transcript.get_length()} bytes")
        
        print("\n7. 证书信息:")
        if hasattr(self, 'server_certificate_chain') and self.server_certificate_chain:
            print(f"   - 证书链包含 {len(self.server_certificate_chain)} 个证书")
            for i, cert in enumerate(self.server_certificate_chain, 1):
                try:
                    subject = cert.subject.rfc4514_string()
                    issuer = cert.issuer.rfc4514_string()
                    print(f"   证书 {i}:")
                    print(f"     - 主题: {subject}")
                    print(f"     - 颁发者: {issuer}")
                except Exception as e:
                    print(f"     [WARN] 解析证书 {i} 失败: {e}")
        else:
            print("   [WARN] 未找到证书信息")
        
        print("="*70)


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("用法: python tls13_client_enhanced.py <hostname> [port]")
        sys.exit(1)
    
    hostname = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    
    client = TLS13ClientEnhanced(hostname=hostname, port=port, verbose=True)
    
    try:
        client.handshake()
        client.print_handshake_summary()
        
        # 发送测试 HTTP 请求
        print("\n" + "="*70)
        print("发送测试 HTTP 请求")
        print("="*70)
        
        http_request = (
            "GET / HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            "User-Agent: TLS13ClientEnhanced/1.0\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode('utf-8')
        
        client.send_application_data(http_request)
        print("[OK] HTTP 请求已发送")
        
        # 接收响应
        print("\n[接收] 接收 HTTP 响应...")
        response_data = b''
        try:
            while True:
                data = client.recv_application_data()
                if not data:
                    break
                response_data += data
                print(f"   收到 {len(data)} bytes，总计 {len(response_data)} bytes")
        except Exception as e:
            print(f"   接收完成或出错: {e}")
        
        if response_data:
            print(f"\n[响应] HTTP 响应 (前 500 字符):")
            print("-"*70)
            print(response_data[:500].decode('utf-8', errors='ignore'))
            if len(response_data) > 500:
                print(f"\n... (还有 {len(response_data) - 500} 字节)")
            print("-"*70)
        
    finally:
        client.close()

