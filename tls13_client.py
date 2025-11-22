"""
TLS 1.3 客户端实现
用于与服务器建立 TLS 1.3 连接并完成握手
"""

import socket
import struct
import hmac
import hashlib
import secrets
import time
from typing import Optional, Tuple, Dict, List
from cryptography.hazmat.primitives.asymmetric import x25519, ec, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.hazmat.backends import default_backend

try:
    from .tls_constants import (
        CONTENT_TYPE_HANDSHAKE, CONTENT_TYPE_APPLICATION_DATA,
        CONTENT_TYPE_ALERT, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
        HANDSHAKE_TYPE_CLIENT_HELLO,
        HANDSHAKE_TYPE_SERVER_HELLO, HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS,
        HANDSHAKE_TYPE_CERTIFICATE, HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
        HANDSHAKE_TYPE_FINISHED, CIPHER_SUITES, NAMED_GROUPS,
        TLS_VERSION_1_2, TLS_VERSION_1_3
    )
    from .tls_client_hello import build_client_hello, generate_client_random
    from .tls_server_hello import parse_server_hello
    from .tls_key_exchange import compute_shared_secret
    from .tls_hkdf import (
        derive_handshake_secret, derive_handshake_traffic_secret,
        derive_master_secret, derive_application_traffic_secret,
        derive_finished_key, derive_traffic_key_iv
    )
    from .tls_transcript import TranscriptHash
    from .tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24, from_bytes_uint24
except ImportError:
    from tls_constants import (
        CONTENT_TYPE_HANDSHAKE, CONTENT_TYPE_APPLICATION_DATA,
        CONTENT_TYPE_ALERT, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
        HANDSHAKE_TYPE_CLIENT_HELLO,
        HANDSHAKE_TYPE_SERVER_HELLO, HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS,
        HANDSHAKE_TYPE_CERTIFICATE, HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
        HANDSHAKE_TYPE_FINISHED, CIPHER_SUITES, NAMED_GROUPS,
        TLS_VERSION_1_2, TLS_VERSION_1_3
    )
    from tls_client_hello import build_client_hello, generate_client_random
    from tls_server_hello import parse_server_hello
    from tls_key_exchange import compute_shared_secret
    from tls_hkdf import (
        derive_handshake_secret, derive_handshake_traffic_secret,
        derive_master_secret, derive_application_traffic_secret,
        derive_finished_key, derive_traffic_key_iv
    )
    from tls_transcript import TranscriptHash
    from tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24, from_bytes_uint24


class TLS13Client:
    """TLS 1.3 客户端"""
    
    def __init__(self, hostname: str, port: int = 443, log_file: Optional[str] = None):
        """
        初始化 TLS 1.3 客户端
        
        Args:
            hostname: 服务器主机名
            port: 服务器端口（默认 443）
            log_file: 日志文件路径（可选）
        """
        self.hostname = hostname
        self.port = port
        self.log_file = log_file
        
        # 如果指定了日志文件，清空它
        if self.log_file:
            try:
                with open(self.log_file, 'w', encoding='utf-8') as f:
                    f.write(f"=== TLS 1.3 Client Log: {hostname}:{port} ===\n")
            except Exception as e:
                print(f"[WARN] 无法创建日志文件: {e}")
                self.log_file = None

        self.sock: Optional[socket.socket] = None
        
        # 握手状态
        self.client_random: Optional[bytes] = None
        self.server_random: Optional[bytes] = None
        self.client_key_shares: Dict[str, Dict[str, bytes]] = {}
        self.server_public_key: Optional[bytes] = None
        self.selected_group: Optional[str] = None
        self.cipher_suite: Optional[int] = None
        
        # 密钥材料
        self.handshake_secret: Optional[bytes] = None
        self.client_handshake_traffic_secret: Optional[bytes] = None
        self.server_handshake_traffic_secret: Optional[bytes] = None
        self.master_secret: Optional[bytes] = None
        self.client_application_traffic_secret: Optional[bytes] = None
        self.server_application_traffic_secret: Optional[bytes] = None
        
        # 加密密钥和 IV
        self.client_handshake_key: Optional[bytes] = None
        self.client_handshake_iv: Optional[bytes] = None
        self.server_handshake_key: Optional[bytes] = None
        self.server_handshake_iv: Optional[bytes] = None
        self.client_application_key: Optional[bytes] = None
        self.client_application_iv: Optional[bytes] = None
        self.server_application_key: Optional[bytes] = None
        self.server_application_iv: Optional[bytes] = None
        
        # 序列号（用于 AEAD）
        self.client_handshake_seq = 0
        self.server_handshake_seq = 0
        self.client_application_seq = 0
        self.server_application_seq = 0
        
        # Transcript Hash
        self.hash_algorithm = 'sha256'
        self.transcript = TranscriptHash(hash_algorithm=self.hash_algorithm)
        
        # 证书信息
        self.server_certificates: List[bytes] = []
        self.server_certificate_chain: List[x509.Certificate] = []

    def _log(self, message: str, end: str = '\n', file_message: Optional[str] = None) -> None:
        """输出日志到控制台和文件"""
        print(message, end=end)
        if self.log_file:
            try:
                content_to_write = file_message if file_message is not None else message
                with open(self.log_file, 'a', encoding='utf-8') as f:
                    f.write(str(content_to_write) + end)
            except Exception:
                pass

    @staticmethod
    def _cipher_suite_hash(cipher_suite: int) -> str:
        if cipher_suite == 0x1302:
            return 'sha384'
        return 'sha256'

    def _set_hash_algorithm_for_cipher(self, cipher_suite: int) -> None:
        hash_alg = self._cipher_suite_hash(cipher_suite)
        old_alg = self.hash_algorithm
        self.hash_algorithm = hash_alg
        self.transcript.hash_algorithm = hash_alg
        # 关键修复：如果哈希算法改变了，重新初始化哈希上下文
        # 这样 _hash_context 会使用新的算法，虽然 get_hash() 会重新计算
        # 但保持一致性很重要
        if old_alg != hash_alg:
            self.transcript._init_hash_context()
            # 重新用新算法更新所有消息到哈希上下文
            self.transcript._hash_context.update(self.transcript.messages)
    
    def _export_key_log(self) -> None:
        """导出密钥日志文件（用于 Wireshark 验证）"""
        if not self.client_random or not self.client_handshake_traffic_secret or not self.server_handshake_traffic_secret:
            return
        
        key_log_file = "tls13_keys.log"
        try:
            with open(key_log_file, 'a') as f:
                # 写入 CLIENT_HANDSHAKE_TRAFFIC_SECRET
                f.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {self.client_random.hex()} {self.client_handshake_traffic_secret.hex()}\n")
                # 写入 SERVER_HANDSHAKE_TRAFFIC_SECRET
                f.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {self.client_random.hex()} {self.server_handshake_traffic_secret.hex()}\n")
            self._log(f"\n[OK] 密钥已导出到 {key_log_file} (可用于 Wireshark 验证)")
        except Exception as e:
            self._log(f"\n[WARN] 密钥导出失败: {e}")

    def _dump_hex_file(self, filename: str, data: bytes) -> None:
        """将二进制数据以十六进制字符串形式写入文件"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(data.hex())
            self._log(f"[OK] 数据已导出到 {filename}")
        except Exception as e:
            self._log(f"[WARN] 无法导出数据到 {filename}: {e}")

    # Alert 描述表
    ALERT_DESCRIPTIONS: Dict[int, str] = {
        0: "close_notify",
        10: "unexpected_message",
        20: "bad_record_mac",
        40: "handshake_failure",
        42: "bad_certificate",
        43: "unsupported_certificate",
        44: "certificate_revoked",
        45: "certificate_expired",
        46: "certificate_unknown",
        47: "illegal_parameter",
        48: "unknown_ca",
        49: "access_denied",
        50: "decode_error",
        51: "decrypt_error",
        70: "protocol_version",
        71: "insufficient_security",
        80: "internal_error",
        86: "inappropriate_fallback",
        90: "user_canceled",
        109: "missing_extension",
        112: "unsupported_extension",
        116: "unrecognized_name",
        120: "no_application_protocol",
    }
        
    def connect(self) -> None:
        """建立 TCP 连接"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        
        # 解析主机名获取 IP 地址
        try:
            ip = socket.gethostbyname(self.hostname)
            self._log(f"[OK] 解析主机名: {self.hostname} -> {ip}")
        except socket.gaierror as e:
            raise ConnectionError(f"无法解析主机名 {self.hostname}: {e}")
        
        try:
            self.sock.connect((ip, self.port))
            self._log(f"[OK] TCP 连接已建立: {ip}:{self.port}")
        except socket.error as e:
            raise ConnectionError(f"无法连接到 {ip}:{self.port}: {e}")
    
    def send_record(self, content_type: int, data: bytes) -> None:
        """
        发送 TLS Record
        
        Args:
            content_type: 内容类型
            data: 数据
        """
        if not self.sock:
            raise RuntimeError("未建立连接")
        
        # TLS Record 格式:
        # ContentType(1) + Version(2) + Length(2) + Data
        version = b'\x03\x03'  # TLS 1.2 (legacy)
        length = struct.pack('!H', len(data))
        record = struct.pack('!B', content_type) + version + length + data
        
        self.sock.sendall(record)
    
    def recv_record(self) -> Tuple[int, bytes, bytes, bytes]:
        """
        接收 TLS Record（优化版，参考 OpenSSL 实现）
        
        参考 OpenSSL s_client.c，需要：
        1. 完整读取 Record 头（5字节）
        2. 完整读取 Record 数据
        3. 正确处理超时和连接错误
        
        Returns:
            (content_type, version, data, record_header) 元组
            record_header: 完整的 5 字节 record header，用于 AAD
        """
        if not self.sock:
            raise RuntimeError("未建立连接")
        
        # 读取 Record 头（5字节）
        # 根据 RFC 8446，Record 格式：
        # ContentType(1) + LegacyVersion(2) + Length(2)
        header = b''
        while len(header) < 5:
            try:
                chunk = self.sock.recv(5 - len(header))
                if not chunk:
                    raise ConnectionError("连接已关闭（读取 Record 头时）")
                header += chunk
            except socket.timeout:
                raise TimeoutError("接收 Record 头超时")
            except socket.error as e:
                raise ConnectionError(f"接收 Record 头时出错: {e}")
        
        content_type = header[0]
        version = header[1:3]
        length = struct.unpack('!H', header[3:5])[0]
        
        # 验证长度（TLS Record 最大长度为 2^14 + 2048 = 18432 字节）
        if length > 18432:
            raise ValueError(f"Record 长度异常: {length} bytes")
        
        # 读取数据（必须完整读取）
        data = b''
        while len(data) < length:
            try:
                chunk = self.sock.recv(length - len(data))
                if not chunk:
                    raise ConnectionError(f"连接已关闭（读取 Record 数据时，已读取 {len(data)}/{length} 字节）")
                data += chunk
            except socket.timeout:
                raise TimeoutError(f"接收 Record 数据超时（已读取 {len(data)}/{length} 字节）")
            except socket.error as e:
                raise ConnectionError(f"接收 Record 数据时出错: {e}")
        
        return content_type, version, data, header
    
    def send_handshake(self, handshake_type: int, handshake_data: bytes) -> None:
        """
        发送握手消息
        
        Args:
            handshake_type: 握手消息类型
            handshake_data: 握手消息数据（不含头部）
        """
        # 握手消息格式: Type(1) + Length(3) + Data
        handshake_msg = struct.pack('!B', handshake_type)
        handshake_msg += to_bytes_uint24(len(handshake_data))
        handshake_msg += handshake_data
        
        # 添加到 Transcript
        self.transcript.add_message(handshake_msg)
        
        # 发送 Record
        self.send_record(CONTENT_TYPE_HANDSHAKE, handshake_msg)
    
    def recv_handshake(self) -> Tuple[int, bytes]:
        """
        接收握手消息
        
        Returns:
            (handshake_type, handshake_data) 元组
        """
        content_type, _, data, _ = self.recv_record()
        
        if content_type == CONTENT_TYPE_ALERT:
            self._handle_alert(data)
        
        if content_type != CONTENT_TYPE_HANDSHAKE:
            raise ValueError(f"期望握手消息，收到内容类型: {content_type}")
        
        if len(data) < 4:
            raise ValueError("握手消息太短")
        
        handshake_type = data[0]
        handshake_length, _ = from_bytes_uint24(data, 1)
        
        if len(data) < 4 + handshake_length:
            raise ValueError(f"握手消息不完整: 期望 {4 + handshake_length} 字节，实际 {len(data)} 字节")
        
        handshake_data = data[4:4+handshake_length]
        
        # 添加到 Transcript
        self.transcript.add_message(data[:4+handshake_length])
        
        return handshake_type, handshake_data
    
    def send_client_hello(self) -> bytes:
        """
        发送 ClientHello 消息
        
        Returns:
            ClientHello 消息字节
        """
        # 生成客户端随机数
        self.client_random = generate_client_random()
        self.client_key_shares = {}
        self.selected_group = None

        key_share_entries: List[Tuple[str, bytes]] = []

        # X25519 密钥对
        x_private = x25519.X25519PrivateKey.generate()
        x_public = x_private.public_key()
        x_private_bytes = x_private.private_bytes_raw()
        x_public_bytes = x_public.public_bytes_raw()
        self.client_key_shares['x25519'] = {
            'private': x_private_bytes,
            'public': x_public_bytes,
        }
        key_share_entries.append(('x25519', x_public_bytes))

        # secp256r1 密钥对
        secp_private = ec.generate_private_key(ec.SECP256R1())
        secp_public = secp_private.public_key()
        secp_private_bytes = secp_private.private_numbers().private_value.to_bytes(
            (secp_private.curve.key_size + 7) // 8,
            'big'
        )
        secp_public_bytes = secp_public.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint
        )
        self.client_key_shares['secp256r1'] = {
            'private': secp_private_bytes,
            'public': secp_public_bytes,
        }
        key_share_entries.append(('secp256r1', secp_public_bytes))

        session_id = secrets.token_bytes(32)

        signature_algs = [
            'rsa_pss_rsae_sha256',
            'rsa_pss_rsae_sha384',
            'rsa_pss_rsae_sha512',
            'rsa_pss_pss_sha256',
            'rsa_pss_pss_sha384',
            'rsa_pss_pss_sha512',
            'ecdsa_secp256r1_sha256',
            'ecdsa_secp384r1_sha384',
            'ecdsa_secp521r1_sha512',
            'rsa_pkcs1_sha256',
            'rsa_pkcs1_sha384',
            'rsa_pkcs1_sha512',
        ]

        # 构建 ClientHello
        client_hello = build_client_hello(
            client_random=self.client_random,
            cipher_suites=[
                'TLS_AES_256_GCM_SHA384',
                'TLS_CHACHA20_POLY1305_SHA256',
                'TLS_AES_128_GCM_SHA256'
            ],
            supported_groups=['x25519', 'secp256r1', 'secp384r1', 'ffdhe2048'],
            signature_algorithms=signature_algs,
            signature_algorithms_cert=signature_algs,
            session_id=session_id,
            key_share_entries=key_share_entries,
            supported_versions=[TLS_VERSION_1_3, TLS_VERSION_1_2],
            server_name=self.hostname,
            alpn_protocols=['http/1.1'],
            psk_key_exchange_modes=[0x01]
        )
        
        # client_hello 已经是完整的握手消息（包括 Type + Length + Body）
        # 添加到 Transcript
        # 注意：根据 RFC 8446，transcript hash 包含完整的握手消息（Type + Length + Body）
        # 不包括 Record 层头部
        self.transcript.add_message(client_hello)
        
        # 导出 ClientHello 到文件
        self._dump_hex_file("Tls13Client_ClientHello.hex", client_hello)
        
        # 发送 Record（Record 的 Data 部分应该包含完整的握手消息，包括 Type + Length + Body）
        self.send_record(CONTENT_TYPE_HANDSHAKE, client_hello)
        
        # 调试：打印 ClientHello 的详细信息
        # if hasattr(self, '_debug_transcript'):
        #     print(f"  [调试] ClientHello 添加到 transcript:")
        #     print(f"    - 长度: {len(client_hello)} bytes")
        #     print(f"    - 前16字节: {client_hello[:16].hex()}")
        #     print(f"    - 类型: {client_hello[0]:02x} (应该是 0x01)")
        
        self._log(f"[OK] ClientHello 已发送 ({len(client_hello)} bytes)")
        self._log(f"  - Client Random: {self.client_random.hex()[:32]}...", 
                  file_message=f"  - Client Random: {self.client_random.hex()}")
        self._log(f"  - Key Shares:")
        for group_name, share in self.client_key_shares.items():
            self._log(f"    * {group_name}: {share['public'].hex()[:32]}...",
                      file_message=f"    * {group_name}: {share['public'].hex()}")
        self._log(f"  - Session ID: {session_id.hex()[:32]}...",
                  file_message=f"  - Session ID: {session_id.hex()}")
        
        return client_hello
    
    def recv_server_hello(self) -> Dict:
        """
        接收并解析 ServerHello 消息
        
        Returns:
            解析后的 ServerHello 数据
        """
        # 先接收 Record 但不添加到 transcript
        content_type, _, data, _ = self.recv_record()
        
        if content_type == CONTENT_TYPE_ALERT:
            self._handle_alert(data)
        
        if content_type != CONTENT_TYPE_HANDSHAKE:
            raise ValueError(f"期望握手消息，收到内容类型: {content_type}")
        
        if len(data) < 4:
            raise ValueError("握手消息太短")
        
        handshake_type = data[0]
        handshake_length, _ = from_bytes_uint24(data, 1)
        
        if handshake_type != HANDSHAKE_TYPE_SERVER_HELLO:
            raise ValueError(f"期望 ServerHello，收到握手类型: {handshake_type}")
        
        if len(data) < 4 + handshake_length:
            raise ValueError(f"握手消息不完整: 期望 {4 + handshake_length} 字节，实际 {len(data)} 字节")
        
        handshake_data = data[4:4+handshake_length]
        server_hello = data[:4+handshake_length]
        
        # 导出 ServerHello 到文件
        self._dump_hex_file("Tls13Client_ServerHello.hex", server_hello)
        
        # [关键调试] 验证 ServerHello 是否完整
        if len(data) != 4 + handshake_length:
            self._log(f"  [警告] ServerHello Record 长度不匹配:")
            self._log(f"    - 期望: {4 + handshake_length} bytes (Type+Length+Body)")
            self._log(f"    - 实际: {len(data)} bytes")
            self._log(f"    - 差异: {len(data) - (4 + handshake_length)} bytes")
            self._log(f"    - 这可能意味着 Record 中包含多个握手消息，或者消息格式不匹配")
            self._log(f"    - data 完整内容: {data.hex()}")
            self._log(f"    - server_hello 提取: {server_hello.hex()}")
        # else:
        #     print(f"  [调试] ServerHello Record 长度匹配: {len(data)} == {4 + handshake_length}")
        
        # 保存 ServerHello 供后续使用
        self.last_server_hello = server_hello
        
        # [关键调试] 打印 ServerHello 的完整字节（用于对比 OpenSSL 服务器发送的）
        # print(f"  [调试] ServerHello 完整字节 ({len(server_hello)} bytes):")
        # print(f"    - 前32字节: {server_hello[:32].hex()}")
        # print(f"    - 后32字节: {server_hello[-32:].hex()}")
        # print(f"    - 完整hex: {server_hello.hex()}")
        
        # 解析 ServerHello（先解析以获取密码套件）
        sh_data = parse_server_hello(server_hello)
        
        self.server_random = sh_data['server_random']
        self.cipher_suite = sh_data['cipher_suite']
        
        # 重要：根据RFC 8446，transcript hash应该包含完整的握手消息（包括Type+Length+Body）
        # 先添加ServerHello到transcript（使用当前哈希算法 SHA256）
        # 然后根据密码套件更新哈希算法，后续计算transcript hash时会使用新算法
        self.transcript.add_message(server_hello)
        
        # 更新哈希算法（根据密码套件）
        # 注意：transcript中已经包含了ClientHello和ServerHello的原始字节
        # 当计算transcript hash时，会使用更新后的哈希算法重新计算
        # 这是关键：在 ServerHello 后，根据密码套件更新哈希算法
        # 0x1302 (TLS_AES_256_GCM_SHA384) -> SHA384
        # 0x1301 (TLS_AES_128_GCM_SHA256) -> SHA256
        old_hash_alg = self.hash_algorithm
        self._set_hash_algorithm_for_cipher(self.cipher_suite)
        
        # 调试：打印哈希算法切换信息
        if old_hash_alg != self.hash_algorithm:
            # print(f"  [调试] 哈希算法已切换: {old_hash_alg} -> {self.hash_algorithm}")
            # print(f"  [调试] ServerHello 添加到 transcript:")
            # print(f"    - 长度: {len(server_hello)} bytes")
            # print(f"    - 前16字节: {server_hello[:16].hex()}")
            # print(f"    - 类型: {server_hello[0]:02x} (应该是 0x02)")
            pass
        
        # 提取服务器公钥
        if sh_data.get('key_share'):
            server_key_share = sh_data['key_share'][0]
            self.server_public_key = server_key_share['key']
            group_id = server_key_share['group']
            
            # 查找组名称
            from tls_constants import NAMED_GROUPS_REVERSE
            self.selected_group = NAMED_GROUPS_REVERSE.get(group_id, f"Unknown(0x{group_id:04x})")

            if self.selected_group not in self.client_key_shares:
                raise ValueError(f"未找到客户端对组 {self.selected_group} 的密钥共享")
        
        self._log(f"[OK] ServerHello 已接收 ({len(server_hello)} bytes)")
        self._log(f"  - Server Random: {self.server_random.hex()[:32]}...",
                  file_message=f"  - Server Random: {self.server_random.hex()}")
        self._log(f"  - Cipher Suite: 0x{self.cipher_suite:04x}")
        self._log(f"  - Selected Group: {self.selected_group}")
        self._log(f"  - Server Public Key: {self.server_public_key.hex()[:32] if self.server_public_key else 'N/A'}...",
                  file_message=f"  - Server Public Key: {self.server_public_key.hex() if self.server_public_key else 'N/A'}")
        
        return sh_data
    
    def compute_shared_secret(self) -> bytes:
        """计算共享密钥"""
        if not self.server_public_key or not self.selected_group:
            raise RuntimeError("缺少密钥交换所需的信息")

        client_share = self.client_key_shares.get(self.selected_group)
        if not client_share:
            raise RuntimeError(f"未找到客户端对组 {self.selected_group} 的密钥共享")
        
        # 验证密钥长度
        client_private = client_share['private']
        client_public = client_share['public']
        server_public = self.server_public_key
        
        # print(f"  [调试] X25519 密钥交换:")
        # print(f"    - Client Private Key 长度: {len(client_private)} bytes")
        # print(f"    - Client Public Key 长度: {len(client_public)} bytes")
        # print(f"    - Server Public Key 长度: {len(server_public)} bytes")
        # print(f"    - Client Private Key: {client_private.hex()[:32]}...")
        # print(f"    - Client Public Key: {client_public.hex()[:32]}...")
        # print(f"    - Server Public Key: {server_public.hex()[:32]}...")
        
        shared_secret = compute_shared_secret(
            self.selected_group,
            client_private,
            server_public
        )
        
        self._log(f"[OK] 共享密钥已计算: {shared_secret.hex()[:32]}...",
                  file_message=f"[OK] 共享密钥已计算: {shared_secret.hex()}")
        # print(f"  [调试] Shared Secret 长度: {len(shared_secret)} bytes")
        # print(f"  [调试] Shared Secret (完整): {shared_secret.hex()}")
        return shared_secret
    
    def derive_handshake_keys(self) -> None:
        """
        派生握手密钥（客户端和服务器）
        
        根据 RFC 8446 Section 7.1:
        握手密钥从 handshake_secret 派生，用于加密握手消息的机密性保护
        """
        # 确保 handshake_secret 已计算
        if self.handshake_secret is None:
            raise RuntimeError("handshake_secret 未计算")

        # 获取完整 transcript (ClientHello + ServerHello)
        # 注意：transcript 应该只包含握手消息（Type + Length + Body），不包括 Record 层
        full_transcript = self.transcript.messages
        
        # 获取 ServerHello 用于调试
        server_hello = self.last_server_hello
        
        # 验证 transcript 内容
        # ClientHello 应该是第一个消息
        if len(full_transcript) < 4:
            raise RuntimeError("Transcript 太短")
        
        # 计算 transcript hash
        # 根据 RFC 8446，使用当前选择的哈希算法（在 ServerHello 后已更新）
        transcript_hash = self.transcript.get_hash()
        
        # [关键修复] 精确验证 transcript hash
        # print(f"  [调试] 详细 Transcript 验证:")
        # print(f"    - ClientHello 长度: {len(self.transcript.messages) - len(server_hello)} bytes")
        # print(f"    - ServerHello 长度: {len(server_hello)} bytes")
        # print(f"    - 完整 transcript 长度: {len(full_transcript)} bytes")
        # print(f"    - Transcript (前64字节): {full_transcript[:64].hex()}")
        # print(f"    - Transcript (后64字节): {full_transcript[-64:].hex()}")
        # print(f"    - 计算的 Transcript Hash ({self.transcript.hash_algorithm}): {transcript_hash.hex()}")
        
        # 验证 transcript 内容：ClientHello 应该以 0x01 开头，ServerHello 应该以 0x02 开头
        # if len(full_transcript) >= 1:
        #     print(f"    - ClientHello 类型: {full_transcript[0]:02x} (应该是 0x01)")
        # if len(full_transcript) >= len(server_hello) + 1:
        #     sh_start = len(full_transcript) - len(server_hello)
        #     print(f"    - ServerHello 在 transcript 中的位置: {sh_start}")
        #     print(f"    - ServerHello 类型: {full_transcript[sh_start]:02x} (应该是 0x02)")
        
        # 验证 transcript hash 计算方式：使用一次性计算 vs 增量更新
        # import hashlib
        # direct_hash = hashlib.sha384(full_transcript).digest() if self.hash_algorithm == 'sha384' else hashlib.sha256(full_transcript).digest()
        # print(f"    - 直接计算 Transcript Hash: {direct_hash.hex()}")
        # print(f"    - 增量更新 Transcript Hash: {transcript_hash.hex()}")
        # print(f"    - 两种方法是否匹配: {direct_hash == transcript_hash}")
        
        # 使用正确的 transcript hash 计算 handshake keys
        # 关键：transcript hash 必须只包含 ClientHello 和 ServerHello
        # 不能包含其他消息，否则密钥派生会失败
        client_handshake_traffic_secret = derive_handshake_traffic_secret(
            self.handshake_secret, transcript_hash, is_client=True, hash_algorithm=self.hash_algorithm
        )
        server_handshake_traffic_secret = derive_handshake_traffic_secret(
            self.handshake_secret, transcript_hash, is_client=False, hash_algorithm=self.hash_algorithm
        )
        
        self._log(f"    - Client Handshake Traffic Secret: {client_handshake_traffic_secret.hex()[:32]}...",
                  file_message=f"    - Client Handshake Traffic Secret: {client_handshake_traffic_secret.hex()}")
        self._log(f"    - Server Handshake Traffic Secret: {server_handshake_traffic_secret.hex()[:32]}...",
                  file_message=f"    - Server Handshake Traffic Secret: {server_handshake_traffic_secret.hex()}")
        
        # 保存 transcript hash 用于后续验证
        self._handshake_transcript_hash = transcript_hash
        
        # 生成密钥和 IV
        key_len = 16 if self.cipher_suite == 0x1301 else 32  # TLS_AES_128_GCM_SHA256 or TLS_AES_256_GCM_SHA384
        iv_len = 12
        
        self.client_handshake_key, self.client_handshake_iv = derive_traffic_key_iv(
            client_handshake_traffic_secret, key_len, iv_len, hash_algorithm=self.hash_algorithm
        )
        self.server_handshake_key, self.server_handshake_iv = derive_traffic_key_iv(
            server_handshake_traffic_secret, key_len, iv_len, hash_algorithm=self.hash_algorithm
        )
        
        # 记录 handshake 密钥供调试
        self.client_handshake_traffic_secret = client_handshake_traffic_secret
        self.server_handshake_traffic_secret = server_handshake_traffic_secret
        
        self._log(f"[OK] 握手密钥已派生")
        self._log(f"  - Client Handshake Key: {self.client_handshake_key.hex()[:32]}...",
                  file_message=f"  - Client Handshake Key: {self.client_handshake_key.hex()}")
        self._log(f"  - Server Handshake Key: {self.server_handshake_key.hex()[:32]}...",
                  file_message=f"  - Server Handshake Key: {self.server_handshake_key.hex()}")
        self._log(f"  - Server Handshake IV: {self.server_handshake_iv.hex()}",
                  file_message=f"  - Server Handshake IV: {self.server_handshake_iv.hex()}")
        
        # 导出密钥日志文件（用于 Wireshark 验证）
        self._export_key_log()
    
    # ----------------------------------------------------------------------
    # TLS 1.3 记录层辅助函数
    # ----------------------------------------------------------------------

    @staticmethod
    def _build_nonce(iv: bytes, sequence: int) -> bytes:
        """
        构建 TLS 1.3 nonce
        
        根据 RFC 8446 Section 5.3:
        nonce = iv XOR (0x00...00 || sequence_number)
        
        具体实现：
        - IV 长度是 12 字节（对于 AES-GCM）
        - 序列号是 64 位（8 字节）大端序整数
        - nonce = IV XOR (0x00000000 || sequence_number)
        - 即：前 4 字节保持不变（XOR 0x00000000），后 8 字节与序列号 XOR
        
        这是标准的左对齐方式，符合RFC 8446规范。
        """
        # 序列号转换为 8 字节大端序
        seq_bytes = sequence.to_bytes(8, 'big')
        
        # 构建 nonce：前 4 字节保持不变，后 8 字节与序列号 XOR
        # 这等价于：nonce = IV XOR (0x00000000 || sequence_number)
        nonce = iv[:4] + bytes(a ^ b for a, b in zip(iv[4:], seq_bytes))
        return nonce

    def _encrypt_tls_plaintext(self, inner_type: int, plaintext: bytes,
                               key: bytes, iv: bytes, seq_attr: str) -> bytes:
        """
        加密 TLS 1.3 明文（参考 OpenSSL 实现）
        
        根据 RFC 8446 Section 5.2:
        - TLSInnerPlaintext = content + content_type + padding
        - 加密后: ciphertext = AEAD-Encrypt(key, nonce, TLSInnerPlaintext, AAD)
        - AAD = Record Header (ContentType + LegacyVersion + Length)
        - Length 字段 = 加密后的数据长度（包括 tag）
        
        注意：AES-GCM 的 tag 是 16 字节，所以 ciphertext_length = len(inner_plaintext) + 16
        """
        sequence = getattr(self, seq_attr)
        nonce = self._build_nonce(iv, sequence)

        # TLSInnerPlaintext = content + content_type + padding
        # padding 是可选的，我们这里不添加（OpenSSL 也不添加）
        inner_plaintext = plaintext + bytes([inner_type])
        
        # 计算加密后的长度（包括 16 字节的 tag）
        # AES-GCM 总是添加 16 字节的 tag
        ciphertext_length = len(inner_plaintext) + 16
        
        # 构造 header，Length 字段 = ciphertext 长度（包括 tag）
        header = bytes([CONTENT_TYPE_APPLICATION_DATA]) + b'\x03\x03' + struct.pack('!H', ciphertext_length)
        
        # 使用正确的 header 作为 AAD 进行加密
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, inner_plaintext, header)

        setattr(self, seq_attr, sequence + 1)
        return header + ciphertext

    def _decrypt_tls_ciphertext(self, header: bytes, ciphertext: bytes,
                                key: bytes, iv: bytes, seq_attr: str) -> Tuple[int, bytes]:
        """
        解密 TLS 1.3 密文（参考 OpenSSL 实现）
        
        根据 RFC 8446 Section 5.2:
        - AAD = Record Header (ContentType + LegacyVersion + Length)
        - Length 字段 = 加密后的数据长度（包括 tag）
        - TLSInnerPlaintext = AEAD-Decrypt(key, nonce, ciphertext, AAD)
        - TLSInnerPlaintext = content + content_type + padding
        """
        sequence = getattr(self, seq_attr)
        nonce = self._build_nonce(iv, sequence)

        # 验证 header 格式
        if len(header) != 5:
            raise ValueError(f"Record header 长度错误: {len(header)} bytes (应该是 5 bytes)")
        
        # 验证 Length 字段是否与 ciphertext 长度匹配
        header_length = struct.unpack('!H', header[3:5])[0]
        if header_length != len(ciphertext):
            raise ValueError(f"Record Length 字段 ({header_length}) 与 ciphertext 长度 ({len(ciphertext)}) 不匹配")
        
        # 验证 ciphertext 长度（至少应该包含 tag）
        if len(ciphertext) < 16:
            raise ValueError(f"Ciphertext 太短: {len(ciphertext)} bytes (至少需要 16 bytes for tag)")

        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, header)
        except Exception as e:
            # 提供详细的错误信息
            raise ValueError(f"解密失败: {e}. "
                           f"Key: {key.hex()[:32]}..., "
                           f"Nonce: {nonce.hex()}, "
                           f"Header: {header.hex()}, "
                           f"Ciphertext length: {len(ciphertext)}")

        setattr(self, seq_attr, sequence + 1)

        if not plaintext:
            raise ValueError("解密得到空的 TLSInnerPlaintext")

        # TLSInnerPlaintext = content + content_type + padding
        # 扫描末尾的 padding（全为 0x00），直到找到非零字节（Content Type）
        i = len(plaintext) - 1
        while i >= 0 and plaintext[i] == 0:
            i -= 1
            
        if i < 0:
            raise ValueError("解密失败: 全是零填充，未找到 Content Type")
            
        inner_type = plaintext[i]
        data = plaintext[:i]

        return inner_type, data

    @staticmethod
    def _parse_handshake_messages(data: bytes) -> List[Tuple[int, bytes, bytes]]:
        messages = []
        offset = 0
        while offset + 4 <= len(data):
            handshake_type = data[offset]
            length = int.from_bytes(data[offset+1:offset+4], 'big')
            end = offset + 4 + length
            if end > len(data):
                raise ValueError("握手消息长度不正确")
            handshake_msg = data[offset:end]
            body = data[offset+4:end]
            messages.append((handshake_type, handshake_msg, body))
            offset = end

        if offset != len(data):
            raise ValueError("握手消息解析时存在多余数据")

        return messages
    
    def _parse_certificate_message(self, body: bytes) -> None:
        """
        解析 TLS 1.3 Certificate 消息
        
        TLS 1.3 Certificate 消息格式:
        - certificate_request_context (1 byte, 服务器为0)
        - certificate_list (3 bytes length + certificates)
          - certificate_entry (3 bytes length + certificate_data)
            - cert_data (3 bytes length + DER certificate)
            - extensions (2 bytes length + extension_data)
        """
        if len(body) < 1:
            return
        
        offset = 0
        # 读取 certificate_request_context (1 byte)
        cert_request_context_len = body[offset]
        offset += 1
        
        if cert_request_context_len > 0:
            cert_request_context = body[offset:offset + cert_request_context_len]
            offset += cert_request_context_len
        else:
            cert_request_context = b''
        
        # 读取 certificate_list 长度 (3 bytes)
        if len(body) < offset + 3:
            self._log(f"  [WARN] 证书消息太短，无法读取列表长度")
            return
        cert_list_len = int.from_bytes(body[offset:offset+3], 'big')
        offset += 3
        
        # 解析证书列表
        cert_list_end = offset + cert_list_len
        self.server_certificates = []
        self.server_certificate_chain = []
        
        while offset < cert_list_end:
            # 1. 读取 cert_data 长度 (3 bytes)
            if offset + 3 > cert_list_end:
                self._log(f"  [WARN] 剩余数据不足以读取 cert_data 长度")
                break
                
            cert_data_len = int.from_bytes(body[offset:offset+3], 'big')
            offset += 3
            
            # 2. 读取 cert_data
            if offset + cert_data_len > cert_list_end:
                self._log(f"  [WARN] cert_data 长度超出范围")
                break
                
            cert_der = body[offset:offset + cert_data_len]
            offset += cert_data_len
            
            self.server_certificates.append(cert_der)
            
            # 解析证书
            try:
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                self.server_certificate_chain.append(cert)
            except Exception as e:
                self._log(f"  [WARN] 解析证书失败: {e}")
            
            # 3. 读取 extensions 长度 (2 bytes)
            if offset + 2 > cert_list_end:
                self._log(f"  [WARN] 剩余数据不足以读取 extensions 长度")
                break
                
            extensions_len = int.from_bytes(body[offset:offset+2], 'big')
            offset += 2
            
            # 4. 读取 extensions
            if offset + extensions_len > cert_list_end:
                self._log(f"  [WARN] extensions 长度超出范围")
                break
                
            # extensions = body[offset:offset + extensions_len]
            offset += extensions_len
        
        # 打印证书信息
        if self.server_certificate_chain:
            self._log(f"  📜 证书链包含 {len(self.server_certificate_chain)} 个证书:")
            for i, cert in enumerate(self.server_certificate_chain, 1):
                try:
                    subject = cert.subject.rfc4514_string()
                    issuer = cert.issuer.rfc4514_string()
                    serial = cert.serial_number
                    not_before = cert.not_valid_before
                    not_after = cert.not_valid_after
                    
                    self._log(f"    证书 {i}:")
                    self._log(f"      - 主题 (Subject): {subject}")
                    self._log(f"      - 颁发者 (Issuer): {issuer}")
                    self._log(f"      - 序列号 (Serial): {serial}")
                    self._log(f"      - 有效期: {not_before} 至 {not_after}")
                    
                    # 提取公钥信息
                    public_key = cert.public_key()
                    if isinstance(public_key, rsa.RSAPublicKey):
                        public_numbers = public_key.public_numbers()
                        self._log(f"      - 公钥类型: RSA")
                        self._log(f"      - RSA 模数 (n): {public_numbers.n}")
                        self._log(f"      - RSA 指数 (e): {public_numbers.e}")
                    elif isinstance(public_key, ec.EllipticCurvePublicKey):
                        public_numbers = public_key.public_numbers()
                        self._log(f"      - 公钥类型: ECDSA")
                        self._log(f"      - 曲线: {public_key.curve.name}")
                        self._log(f"      - 公钥点 (x): {public_numbers.x}")
                        self._log(f"      - 公钥点 (y): {public_numbers.y}")
                    
                    self._log("")
                except Exception as e:
                    self._log(f"      [WARN] 解析证书 {i} 信息失败: {e}")

    # ------------------------------------------------------------------
    # 加密握手/应用数据收发
    # ------------------------------------------------------------------

    def recv_encrypted_handshake_messages(self) -> List[Tuple[int, bytes, bytes]]:
        """
        接收加密的握手消息（优化版，参考 OpenSSL s_client.c）
        
        根据 OpenSSL 的实现，需要：
        1. 持续读取 Record 直到获得完整的握手消息
        2. 正确处理多个 Record 的情况
        3. 处理 ChangeCipherSpec 和 Alert 消息
        4. 累积所有握手消息后再解析
        """
        all_plaintext = b''
        record_count = 0
        max_records = 10  # 防止无限循环
        
        while record_count < max_records:
            try:
                # 设置超时，避免无限等待
                if hasattr(self.sock, 'settimeout'):
                    self.sock.settimeout(10)
                
                content_type, version, ciphertext, record_header = self.recv_record()
                record_count += 1

                # print(f"  [调试] 接收 Record #{record_count}: content_type={content_type:02x}, length={len(ciphertext)} bytes")

                if content_type == CONTENT_TYPE_ALERT:
                    self._handle_alert(ciphertext)
                    continue

                if content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
                    # TLS 1.3 允许发送兼容性的 ChangeCipherSpec，占位单字节 0x01
                    # print(f"  [调试] 跳过 ChangeCipherSpec record")
                    # ChangeCipherSpec 不递增序列号，Application Data 从 0 开始
                    # print(f"  [调试] ChangeCipherSpec 收到，序列号保持为 {self.server_handshake_seq}")
                    continue

                if content_type != CONTENT_TYPE_APPLICATION_DATA:
                    raise ValueError(f"期望 Application Data，收到内容类型: {content_type}")

                # 使用服务器发送的原始 record header 作为 AAD
                header = record_header
                
                # 关键调试：检查 ciphertext 长度
                # 23 字节太短了（16 字节 tag + 7 字节数据），可能只是部分消息
                if len(ciphertext) < 32:
                    # print(f"  [警告] Ciphertext 长度异常短: {len(ciphertext)} bytes")
                    # print(f"    - 这可能是服务器发送的第一个 Record 的一部分")
                    # print(f"    - 继续读取更多 Record...")
                    pass
                
                # 尝试解密
                # 关键：在解密前，确保使用正确的密钥和 IV
                # 这些密钥是在 derive_handshake_keys 时派生的，不应该改变
                try:
                    # 打印解密前的关键信息（用于调试）
                    nonce = self._build_nonce(self.server_handshake_iv, self.server_handshake_seq)
                    current_transcript_hash = self.transcript.get_hash()
                    
                    # print(f"  [调试] 解密前检查:")
                    # print(f"    - Sequence: {self.server_handshake_seq}")
                    # print(f"    - IV: {self.server_handshake_iv.hex()}")
                    # print(f"    - Nonce: {nonce.hex()}")
                    # print(f"    - Key: {self.server_handshake_key.hex()}")
                    # print(f"    - Key 长度: {len(self.server_handshake_key)} bytes")
                    # print(f"    - Header/AAD: {header.hex()}")
                    # print(f"    - Ciphertext 长度: {len(ciphertext)} bytes")
                    # print(f"    - Ciphertext (完整): {ciphertext.hex()}")
                    # print(f"    - 当前 Transcript Hash: {current_transcript_hash.hex()}")
                    if hasattr(self, '_handshake_transcript_hash'):
                        # print(f"    - 握手时 Transcript Hash: {self._handshake_transcript_hash.hex()}")
                        if current_transcript_hash != self._handshake_transcript_hash:
                            self._log(f"    - [警告] Transcript Hash 已改变！这会导致解密失败！")
                            # print(f"    - Transcript 长度: {len(self.transcript.messages)} bytes")
                            # print(f"    - Transcript 前64字节: {self.transcript.messages[:64].hex()}")
                            pass
                    # print(f"    - Server Handshake Traffic Secret: {self.server_handshake_traffic_secret.hex()}")
                    
                    # 关键调试：打印完整的密钥派生信息
                    # print(f"    - [密钥派生验证]:")
                    # print(f"      - Handshake Secret: {self.handshake_secret.hex()}")
                    # print(f"      - Transcript Hash (用于派生): {self._handshake_transcript_hash.hex()}")
                    # print(f"      - Label: 's hs traffic'")
                    # print(f"      - Context: {self._handshake_transcript_hash.hex()}")
                    
                    inner_type, plaintext = self._decrypt_tls_ciphertext(
                        header, ciphertext, self.server_handshake_key, self.server_handshake_iv,
                        'server_handshake_seq'
                    )
                    
                    # print(f"  [调试] 解密成功: inner_type={inner_type:02x}, plaintext={len(plaintext)} bytes")
                    
                    if inner_type == CONTENT_TYPE_HANDSHAKE:
                        # 累积握手消息
                        all_plaintext += plaintext
                        
                        # 尝试解析，检查是否已收到完整的握手消息
                        try:
                            messages = self._parse_handshake_messages(all_plaintext)
                            # 如果解析成功，检查是否包含 Finished 消息
                            has_finished = any(msg_type == HANDSHAKE_TYPE_FINISHED 
                                             for msg_type, _, _ in messages)
                            if has_finished:
                                # print(f"  [调试] 已收到完整的握手消息（包含 Finished）")
                                return messages
                            else:
                                # print(f"  [调试] 已解析 {len(messages)} 个握手消息，继续等待...")
                                # 继续读取更多 Record
                                continue
                        except ValueError as parse_err:
                            # 解析失败可能是因为消息不完整，继续读取
                            # print(f"  [调试] 消息可能不完整，继续读取: {parse_err}")
                            continue
                    else:
                        # 非握手消息，可能是应用数据（不应该在握手阶段出现）
                        raise ValueError(f"在握手阶段收到非握手消息: inner_type={inner_type:02x}")
                        
                except Exception as e:
                    self._log(f"  [错误] 解密失败: {e}")
                    # print(f"  [调试] 解密参数:")
                    # print(f"    - Content Type: {content_type:02x}")
                    # print(f"    - Version: {version.hex()}")
                    # print(f"    - Ciphertext 长度: {len(ciphertext)} bytes")
                    # print(f"    - Sequence: {self.server_handshake_seq}")
                    # print(f"    - IV: {self.server_handshake_iv.hex()}")
                    # print(f"    - Key: {self.server_handshake_key.hex()}")
                    # print(f"    - Header/AAD: {header.hex()}")
                    # print(f"    - Transcript Hash: {self.transcript.get_hash().hex()}")
                    
                    # 关键：如果 ciphertext 太短（< 32 字节），可能是服务器发送了多个 Record
                    # 或者第一个 Record 不是完整的握手消息
                    # 尝试继续读取更多 Record，看看是否能获得完整的握手消息
                    if len(ciphertext) < 32:
                        # print(f"  [提示] Ciphertext 太短 ({len(ciphertext)} bytes)，可能是服务器发送了多个 Record")
                        # print(f"  [提示] 继续读取更多 Record...")
                        # 不立即抛出异常，继续循环尝试读取更多 Record
                        continue
                    
                    # 尝试手动验证解密参数
                    # print(f"  [调试] 手动验证解密参数:")
                    # print(f"    - AAD 格式验证:")
                    # print(f"      * ContentType: {header[0]:02x} (应该是 0x17 for Application Data)")
                    # print(f"      * LegacyVersion: {header[1:3].hex()} (应该是 0x0303)")
                    # print(f"      * Length: {struct.unpack('!H', header[3:5])[0]} bytes (应该是 {len(ciphertext)})")
                    # print(f"    - Nonce 构建验证:")
                    # seq_bytes = self.server_handshake_seq.to_bytes(8, 'big')
                    # nonce_manual = self.server_handshake_iv[:4] + bytes(a ^ b for a, b in zip(self.server_handshake_iv[4:], seq_bytes))
                    # print(f"      * Sequence bytes: {seq_bytes.hex()}")
                    # print(f"      * Nonce (手动计算): {nonce_manual.hex()}")
                    # print(f"      * Nonce (方法计算): {self._build_nonce(self.server_handshake_iv, self.server_handshake_seq).hex()}")
                    # print(f"      * 匹配: {nonce_manual.hex() == self._build_nonce(self.server_handshake_iv, self.server_handshake_seq).hex()}")
                    
                    # 将详细信息写入文件
                    try:
                        with open("tls13_debug.log", "w", encoding="utf-8") as f:
                            f.write("=== TLS 1.3 解密失败调试信息 ===\n\n")
                            f.write(f"错误: {e}\n\n")
                            f.write(f"Client Random: {self.client_random.hex()}\n")
                            f.write(f"Server Random: {self.server_random.hex()}\n")
                            f.write(f"Cipher Suite: 0x{self.cipher_suite:04x}\n")
                            f.write(f"Hash Algorithm: {self.hash_algorithm}\n\n")
                            f.write(f"Transcript Hash: {self.transcript.get_hash().hex()}\n")
                            f.write(f"Transcript 长度: {len(self.transcript.messages)} bytes\n")
                            f.write(f"Server Handshake Traffic Secret: {self.server_handshake_traffic_secret.hex()}\n")
                            f.write(f"Server Handshake Key: {self.server_handshake_key.hex()}\n")
                            f.write(f"Server Handshake IV: {self.server_handshake_iv.hex()}\n")
                            f.write(f"Sequence: {self.server_handshake_seq}\n")
                            f.write(f"Header/AAD: {header.hex()}\n")
                            f.write(f"Ciphertext 长度: {len(ciphertext)} bytes\n")
                        self._log(f"  [提示] 详细调试信息已保存到 tls13_debug.log")
                    except Exception as log_error:
                        self._log(f"  [警告] 无法写入调试日志: {log_error}")
                    
                    # 如果已经尝试了多个 Record 仍然失败，才抛出异常
                    if record_count >= 3:
                        raise ValueError(f"解密失败，已尝试 {record_count} 个 Record: {e}")
                    else:
                        # print(f"  [提示] 继续尝试读取更多 Record...")
                        # Increment sequence even on failure to try next sequence number
                        self.server_handshake_seq += 1
                        # print(f"  [调试] 递增序列号至 {self.server_handshake_seq}")
                        continue
                    
            except socket.timeout:
                if all_plaintext:
                    # 如果已经收到一些数据，尝试解析
                    try:
                        messages = self._parse_handshake_messages(all_plaintext)
                        # print(f"  [调试] 超时，但已收到 {len(messages)} 个握手消息")
                        return messages
                    except ValueError:
                        pass
                raise TimeoutError("接收握手消息超时")
            except ConnectionError as e:
                if all_plaintext:
                    # 如果已经收到一些数据，尝试解析
                    try:
                        messages = self._parse_handshake_messages(all_plaintext)
                        # print(f"  [调试] 连接错误，但已收到 {len(messages)} 个握手消息")
                        return messages
                    except ValueError:
                        pass
                raise
        
        # 如果循环结束，尝试解析已收到的数据
        if all_plaintext:
            try:
                messages = self._parse_handshake_messages(all_plaintext)
                # print(f"  [警告] 达到最大 Record 数，但已收到 {len(messages)} 个握手消息")
                return messages
            except ValueError:
                pass
        
        raise RuntimeError(f"无法接收完整的握手消息（已读取 {record_count} 个 Record）")

    def send_encrypted_handshake_message(self, handshake_msg: bytes) -> None:
        if not self.client_handshake_key or not self.client_handshake_iv:
            raise RuntimeError("握手密钥未派生")

        record = self._encrypt_tls_plaintext(
            CONTENT_TYPE_HANDSHAKE,
            handshake_msg,
            self.client_handshake_key,
            self.client_handshake_iv,
            'client_handshake_seq'
        )

        self.sock.sendall(record)

    def send_encrypted_application_data(self, data: bytes) -> None:
        if not self.client_application_key or not self.client_application_iv:
            raise RuntimeError("应用密钥未派生")

        record = self._encrypt_tls_plaintext(
            CONTENT_TYPE_APPLICATION_DATA,
            data,
            self.client_application_key,
            self.client_application_iv,
            'client_application_seq'
        )

        self.sock.sendall(record)

    def recv_encrypted_application_data(self) -> bytes:
        """
        接收应用数据（解密）
        
        注意：握手完成后，服务器可能会发送 NewSessionTicket 等握手消息（Type 22），
        这些消息被加密在 Application Data (Type 23) 记录中。
        我们需要处理这些消息，直到收到真正的应用数据。
        """
        while True:
            content_type, version, ciphertext, record_header = self.recv_record()

            if content_type != CONTENT_TYPE_APPLICATION_DATA:
                # 如果收到 Alert，处理它
                if content_type == CONTENT_TYPE_ALERT:
                    self._handle_alert(ciphertext)
                
                # 如果收到 ChangeCipherSpec，忽略它
                if content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
                    continue
                    
                raise ValueError(f"期望 Application Data，收到内容类型: {content_type}")

            if not self.server_application_key or not self.server_application_iv:
                raise RuntimeError("应用密钥未派生")

            # 使用服务器发送的原始 record header 作为 AAD
            header = record_header
            inner_type, plaintext = self._decrypt_tls_ciphertext(
                header, ciphertext, self.server_application_key, self.server_application_iv,
                'server_application_seq'
            )

            if inner_type == CONTENT_TYPE_HANDSHAKE:
                # 这是一个握手消息（如 NewSessionTicket），我们暂时忽略它
                # 但需要解析它以确保它是完整的
                # print(f"  [调试] 收到握手消息 (Type {inner_type})，忽略并继续等待应用数据...")
                continue
            
            if inner_type == CONTENT_TYPE_ALERT:
                # 处理加密的 Alert
                if len(plaintext) >= 2:
                    level = plaintext[0]
                    description = plaintext[1]
                    if level == 1 and description == 0: # warning, close_notify
                        # print(f"  [调试] 收到 CloseNotify，关闭连接")
                        return b''
                    else:
                        # 其他 Alert
                        level_str = {1: "warning", 2: "fatal"}.get(level, f"unknown({level})")
                        desc_str = self.ALERT_DESCRIPTIONS.get(description, f"unknown({description})")
                        self._log(f"  [警告] 收到加密 Alert: {level_str}, {desc_str}")
                        if level == 2:
                            raise TLSAlert(level_str, desc_str, plaintext)
                return b''
            
            if inner_type != CONTENT_TYPE_APPLICATION_DATA:
                raise ValueError(f"期望应用数据，实际类型: {inner_type}")

            return plaintext
    
    def send_finished(self) -> None:
        """发送 Client Finished 消息"""
        # 计算 Transcript Hash（到 Server Finished 之后）
        transcript_hash = self.transcript.get_hash()
        
        # 派生 Finished Key
        finished_key = derive_finished_key(self.client_handshake_traffic_secret, hash_algorithm=self.hash_algorithm)
        
        # 计算 Finished MAC（使用密码套件对应的哈希算法）
        hash_func = hashlib.sha256 if self.hash_algorithm == 'sha256' else hashlib.sha384
        finished_mac = hmac.new(finished_key, transcript_hash, hash_func).digest()
        
        # 构建 Finished 消息
        finished_data = finished_mac
        
        # 构建握手消息
        handshake_msg = struct.pack('!B', HANDSHAKE_TYPE_FINISHED)
        handshake_msg += to_bytes_uint24(len(finished_data))
        handshake_msg += finished_data

        # 导出 Client Finished 到文件
        self._dump_hex_file("Tls13Client_ClientFinished.hex", handshake_msg)

        # 加密并发送
        self.send_encrypted_handshake_message(handshake_msg)

        # 发送后将消息加入 Transcript
        self.transcript.add_message(handshake_msg)

        self._log(f"[OK] Client Finished 已发送")
        self._log(f"  - Finished MAC: {finished_mac.hex()[:32]}...",
                  file_message=f"  - Finished MAC: {finished_mac.hex()}")
    
    def verify_server_finished(self, finished_data: bytes) -> bool:
        """
        验证 Server Finished 消息
        
        Args:
            finished_data: Finished 消息的 verify_data
            
        Returns:
            验证是否成功
        """
        # 计算 Transcript Hash（到 Server Finished 之前）
        # 注意：Server Finished消息还没有被添加到transcript，所以这里直接计算即可
        transcript_hash = self.transcript.get_hash()
        
        # 派生 Finished Key
        finished_key = derive_finished_key(self.server_handshake_traffic_secret, hash_algorithm=self.hash_algorithm)
        
        # 计算期望的 Finished MAC（使用密码套件对应的哈希算法）
        hash_func = hashlib.sha256 if self.hash_algorithm == 'sha256' else hashlib.sha384
        expected_mac = hmac.new(finished_key, transcript_hash, hash_func).digest()
        
        # 验证
        if hmac.compare_digest(finished_data, expected_mac):
            self._log(f"[OK] Server Finished 验证成功")
            return True
        else:
            self._log(f"[FAIL] Server Finished 验证失败")
            self._log(f"  期望: {expected_mac.hex()[:32]}...",
                      file_message=f"  期望: {expected_mac.hex()}")
            self._log(f"  实际: {finished_data.hex()[:32]}...",
                      file_message=f"  实际: {finished_data.hex()}")
            return False
    
    def derive_application_keys(self, transcript_hash: Optional[bytes] = None) -> None:
        """
        派生应用阶段的密钥
        
        Args:
            transcript_hash: 用于派生密钥的 Transcript Hash (ClientHello...ServerFinished)
                           如果为 None，则使用当前 transcript 的 hash (可能包含 ClientFinished)
        """
        # 如果未提供 transcript_hash，则计算当前的 hash
        # 注意：根据 RFC 8446，应用密钥派生应该使用 ClientHello...ServerFinished 的 hash
        # 不应该包含 ClientFinished
        if transcript_hash is None:
            transcript_hash = self.transcript.get_hash()
        
        # 派生 Master Secret
        _, self.master_secret = derive_master_secret(self.handshake_secret, transcript_hash, hash_algorithm=self.hash_algorithm)
        
        # 派生 Application Traffic Secrets
        self.client_application_traffic_secret = derive_application_traffic_secret(
            self.master_secret, transcript_hash, is_client=True, hash_algorithm=self.hash_algorithm
        )
        self.server_application_traffic_secret = derive_application_traffic_secret(
            self.master_secret, transcript_hash, is_client=False, hash_algorithm=self.hash_algorithm
        )
        
        # 派生密钥和 IV
        key_len = 16 if self.cipher_suite == 0x1301 else 32
        iv_len = 12
        
        self.client_application_key, self.client_application_iv = derive_traffic_key_iv(
            self.client_application_traffic_secret, key_len, iv_len, hash_algorithm=self.hash_algorithm
        )
        self.server_application_key, self.server_application_iv = derive_traffic_key_iv(
            self.server_application_traffic_secret, key_len, iv_len, hash_algorithm=self.hash_algorithm
        )
        
        self._log(f"[OK] 应用密钥已派生")
        self._log(f"  - Client Application Key: {self.client_application_key.hex()[:32]}...",
                  file_message=f"  - Client Application Key: {self.client_application_key.hex()}")
        self._log(f"  - Server Application Key: {self.server_application_key.hex()[:32]}...",
                  file_message=f"  - Server Application Key: {self.server_application_key.hex()}")
    
    def handshake(self) -> None:
        """
        执行完整的 TLS 1.3 握手（优化版，参考 OpenSSL s_client.c）
        
        参考 OpenSSL 的实现，握手流程应该：
        1. 建立 TCP 连接
        2. 发送 ClientHello
        3. 接收 ServerHello
        4. 计算共享密钥并派生 Handshake Secret
        5. 派生握手密钥
        6. 接收加密的握手消息（可能分多个 Record）
        7. 发送 Client Finished
        8. 派生应用密钥
        """
        self._log("=" * 60)
        self._log("开始 TLS 1.3 握手")
        self._log("=" * 60)
        
        try:
            # 1. 建立 TCP 连接
            self.connect()
            
            # 2. 发送 ClientHello
            self.send_client_hello()
            
            # 3. 接收 ServerHello
            self.recv_server_hello()
            
            # 4. 计算共享密钥并派生 Handshake Secret
            shared_secret = self.compute_shared_secret()
            _, _, self.handshake_secret = derive_handshake_secret(
                shared_secret,
                hash_algorithm=self.hash_algorithm
            )
            
            # 验证 handshake_secret 长度
            expected_len = 48 if self.hash_algorithm == 'sha384' else 32
            if len(self.handshake_secret) != expected_len:
                raise RuntimeError(f"Handshake Secret 长度错误: {len(self.handshake_secret)} bytes (应该是 {expected_len} bytes)")
            
            # 5. 派生握手密钥
            self.derive_handshake_keys()
            
            # 6. 接收加密的握手消息（EncryptedExtensions, Certificate, CertificateVerify, Server Finished）
            # 参考 OpenSSL：需要持续读取直到收到 Finished 消息
            self._log("\n接收加密的握手消息...")
            server_finished_received = False
            max_attempts = 5  # 最多尝试 5 次
            attempt = 0

            while not server_finished_received and attempt < max_attempts:
                attempt += 1
                try:
                    handshake_messages = self.recv_encrypted_handshake_messages()

                    for handshake_type, handshake_msg, body in handshake_messages:
                        if handshake_type == HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS:
                            self.transcript.add_message(handshake_msg)
                            self._dump_hex_file("Tls13Client_EncryptedExtensions.hex", handshake_msg)
                            self._log(f"[OK] EncryptedExtensions 已接收 ({len(body)} bytes)")
                        elif handshake_type == HANDSHAKE_TYPE_CERTIFICATE:
                            self.transcript.add_message(handshake_msg)
                            self._dump_hex_file("Tls13Client_Certificate.hex", handshake_msg)
                            self._log(f"[OK] Certificate 已接收 ({len(body)} bytes)")
                            # 解析证书信息
                            self._parse_certificate_message(body)
                        elif handshake_type == HANDSHAKE_TYPE_CERTIFICATE_VERIFY:
                            self.transcript.add_message(handshake_msg)
                            self._dump_hex_file("Tls13Client_CertificateVerify.hex", handshake_msg)
                            self._log(f"[OK] CertificateVerify 已接收 ({len(body)} bytes)")
                        elif handshake_type == HANDSHAKE_TYPE_FINISHED:
                            self._dump_hex_file("Tls13Client_ServerFinished.hex", handshake_msg)
                            self._log(f"[OK] Server Finished 已接收 ({len(body)} bytes)")
                            if not self.verify_server_finished(body):
                                raise ValueError("Server Finished 校验失败")
                            # 校验通过后再将消息加入 Transcript
                            self.transcript.add_message(handshake_msg)
                            server_finished_received = True
                            break
                        else:
                            self.transcript.add_message(handshake_msg)
                            self._log(f"[WARN] 收到未知的握手消息类型: {handshake_type}")
                    
                    if server_finished_received:
                        break
                        
                except (TimeoutError, ConnectionError) as e:
                    if attempt < max_attempts:
                        self._log(f"[WARN] 接收握手消息失败（尝试 {attempt}/{max_attempts}）: {e}")
                        time.sleep(0.5)  # 短暂等待后重试
                        continue
                    else:
                        raise
            
            if not server_finished_received:
                raise RuntimeError("未收到 Server Finished 消息")
            
            # 关键：在发送 Client Finished 之前，保存当前的 Transcript Hash
            # 因为应用密钥派生需要 ClientHello...ServerFinished 的 Hash
            # 而 send_finished 会将 Client Finished 加入 Transcript
            transcript_hash_up_to_server_finished = self.transcript.get_hash()
            
            # 7. 发送 Client Finished
            self.send_finished()
            
            # 8. 派生应用密钥
            # 使用之前保存的 Hash (ClientHello...ServerFinished)
            self.derive_application_keys(transcript_hash_up_to_server_finished)
            
            self._log("\n" + "=" * 60)
            self._log("[OK] TLS 1.3 握手完成")
            self._log("=" * 60)
            
        except Exception as e:
            self._log("\n" + "=" * 60)
            self._log(f"[FAIL] TLS 1.3 握手失败: {e}")
            self._log("=" * 60)
            import traceback
            traceback.print_exc()
            raise
    
    def send_application_data(self, data: bytes) -> None:
        """
        发送应用数据（加密）
        
        Args:
            data: 应用数据
        """
        self.send_encrypted_application_data(data)
    
    def recv_application_data(self) -> bytes:
        """
        接收应用数据（解密）
        
        Returns:
            解密后的应用数据
        """
        return self.recv_encrypted_application_data()
    
    def close(self) -> None:
        """关闭连接"""
        if self.sock:
            self.sock.close()
            self.sock = None
            self._log("[OK] 连接已关闭")

    # ------------------------------------------------------------------
    # Alert 处理
    # ------------------------------------------------------------------

    def _handle_alert(self, data: bytes) -> None:
        level = data[0] if len(data) > 0 else None
        description = data[1] if len(data) > 1 else None

        level_str = {1: "warning", 2: "fatal"}.get(level, f"unknown({level})")
        description_str = self.ALERT_DESCRIPTIONS.get(description, f"unknown({description})")

        raise TLSAlert(level_str, description_str, data)


class TLSAlert(Exception):
    def __init__(self, level: str, description: str, raw: bytes):
        super().__init__(f"TLS alert: level={level}, description={description}")
        self.level = level
        self.description = description
        self.raw = raw

