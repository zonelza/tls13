"""
健壮的 PCAP/PCAPNG 和 JSON 解析器
支持多种格式，正确处理嵌套结构
"""

import json
import struct
from pathlib import Path
from typing import Dict, List, Optional, Union, Any
from dataclasses import dataclass


@dataclass
class TLSHandshake:
    """TLS 握手消息数据类"""
    handshake_type: int
    raw_bytes: bytes
    client_random: Optional[bytes] = None
    server_random: Optional[bytes] = None
    session_id: Optional[bytes] = None
    cipher_suite: Optional[int] = None
    extensions: Optional[Dict] = None


class RobustJSONParser:
    """
    健壮的 JSON 解析器
    正确处理 Wireshark 导出的各种 JSON 格式
    """
    
    def __init__(self, json_file: Union[str, Path]):
        self.json_file = Path(json_file)
        self.packets = []
        self._parse()
    
    def _parse(self):
        """解析 JSON 文件，支持多种格式"""
        with open(self.json_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        # 处理不同的 JSON 格式
        if isinstance(data, list):
            # 格式1: 直接是数组 [{...}, {...}]
            self.packets = data
        elif isinstance(data, dict):
            if '_source' in data:
                # 格式2: Elasticsearch 格式 {"_source": {...}}
                self.packets = [data]
            elif 'layers' in data:
                # 格式3: 直接包含 layers
                self.packets = [data]
            elif 'packets' in data:
                # 格式4: 包含 packets 字段
                self.packets = data['packets']
            else:
                # 格式5: 单个数据包
                self.packets = [data]
        else:
            raise ValueError(f"无法识别的 JSON 格式: {type(data)}")
        
        print(f"✓ 已加载 {len(self.packets)} 个数据包")
    
    def get_layers(self, packet: Dict) -> Dict:
        """获取数据包的 layers，支持多种格式"""
        if '_source' in packet:
            return packet['_source'].get('layers', {})
        elif 'layers' in packet:
            return packet['layers']
        elif isinstance(packet, dict):
            # 可能 layers 就是 packet 本身
            return packet
        return {}
    
    def find_layer(self, layers: Dict, layer_name: str) -> Optional[Dict]:
        """查找特定层，支持多种键名格式"""
        # 直接匹配
        if layer_name in layers:
            return layers[layer_name]
        
        # 大小写不敏感匹配
        layer_name_lower = layer_name.lower()
        for key in layers:
            if layer_name_lower in key.lower():
                return layers[key]
        
        return None
    
    def get_field(self, layer: Dict, field_name: str, default: Any = None) -> Any:
        """获取字段值，支持点号分隔的键名和嵌套查找"""
        if not isinstance(layer, dict):
            return default
        
        # 直接访问
        if field_name in layer:
            return layer[field_name]
        
        # 支持点号分隔的键名（Wireshark 格式）
        if '.' in field_name:
            parts = field_name.split('.')
            current = layer
            for part in parts:
                if isinstance(current, dict) and part in current:
                    current = current[part]
                else:
                    return default
            return current
        
        # 模糊匹配（大小写不敏感）
        field_name_lower = field_name.lower()
        for key in layer:
            if field_name_lower in key.lower():
                return layer[key]
        
        return default
    
    def get_all_records(self, tls_layer: Dict) -> List[Dict]:
        """
        获取所有 TLS records，正确处理多个 record 的情况
        Wireshark JSON 中可能有多个 tls.record，但字典会覆盖同名键
        所以需要从原始数据中解析
        """
        records = []
        
        # 方法1: 尝试从 JSON 中查找（可能不完整）
        record_keys = [k for k in tls_layer.keys() if 'record' in k.lower()]
        for key in record_keys:
            record = tls_layer[key]
            if isinstance(record, dict):
                records.append(record)
            elif isinstance(record, list):
                records.extend(record)
        
        return records
    
    def get_raw_tls_data(self, layers: Dict) -> Optional[bytes]:
        """从 TCP 层获取原始 TLS 数据（十六进制字符串转 bytes）"""
        # 优先使用 reassembled data（完整重组的数据）
        # 注意：tcp.segments 是 layers 的一个键，不是 tcp_layer 的子键
        reassembled = None
        
        # 方法1: 直接在 layers 中查找 tcp.segments
        segments = self.find_layer(layers, 'tcp.segments')
        if segments and isinstance(segments, dict):
            reassembled = segments.get('tcp.reassembled.data')
        
        # 方法2: 在 tcp 层查找
        if not reassembled:
            tcp_layer = self.find_layer(layers, 'tcp')
            if tcp_layer:
                reassembled = tcp_layer.get('tcp.reassembled.data')
        
        if reassembled:
            try:
                hex_str = reassembled.replace(':', '').replace(' ', '').replace('\n', '')
                data = bytes.fromhex(hex_str)
                print(f"[调试] 使用 tcp.reassembled.data: {len(data)} bytes, 第一个字节: 0x{data[0]:02x}")
                return data
            except (ValueError, AttributeError) as e:
                print(f"[调试] tcp.reassembled.data 解析失败: {e}")
        
        # 如果没有 reassembled，使用 payload
        tcp_layer = self.find_layer(layers, 'tcp')
        if tcp_layer:
            payload = tcp_layer.get('tcp.payload')
            if payload:
                try:
                    hex_str = payload.replace(':', '').replace(' ', '').replace('\n', '')
                    data = bytes.fromhex(hex_str)
                    print(f"[调试] 使用 tcp.payload: {len(data)} bytes, 第一个字节: 0x{data[0]:02x}")
                    return data
                except (ValueError, AttributeError) as e:
                    print(f"[调试] tcp.payload 解析失败: {e}")
            
            # 尝试 segment_data
            segment_data = tcp_layer.get('tcp.segment_data')
            if segment_data:
                try:
                    hex_str = segment_data.replace(':', '').replace(' ', '').replace('\n', '')
                    data = bytes.fromhex(hex_str)
                    print(f"[调试] 使用 tcp.segment_data: {len(data)} bytes, 第一个字节: 0x{data[0]:02x}")
                    return data
                except (ValueError, AttributeError) as e:
                    print(f"[调试] tcp.segment_data 解析失败: {e}")
        
        print(f"[调试] 无法从 TCP 层获取 TLS 数据")
        if tcp_layer:
            print(f"[调试] TCP 层的键: {list(tcp_layer.keys())[:20]}...")
        print(f"[调试] Layers 的键: {list(layers.keys())[:20]}...")
        return None
    
    def parse_tls_records(self, raw_bytes: bytes) -> List[Dict]:
        """
        从原始字节解析所有 TLS records
        返回格式: [{'content_type': int, 'version': bytes, 'length': int, 'data': bytes, 'handshake_type': int}, ...]
        """
        records = []
        offset = 0
        
        while offset < len(raw_bytes):
            # TLS Record Header: Content Type (1) + Version (2) + Length (2) = 5 bytes
            if offset + 5 > len(raw_bytes):
                break
            
            content_type = raw_bytes[offset]
            version = raw_bytes[offset + 1:offset + 3]
            length = struct.unpack('>H', raw_bytes[offset + 3:offset + 5])[0]
            
            if offset + 5 + length > len(raw_bytes):
                break
            
            record_data = raw_bytes[offset + 5:offset + 5 + length]
            
            record = {
                'content_type': content_type,
                'version': version,
                'length': length,
                'data': record_data,
                'handshake_type': None
            }
            
            # 如果是 Handshake 消息 (content_type = 22)
            if content_type == 22 and len(record_data) >= 4:
                handshake_type = record_data[0]
                handshake_length = struct.unpack('>I', b'\x00' + record_data[1:4])[0]
                record['handshake_type'] = handshake_type
                record['handshake_length'] = handshake_length
            
            records.append(record)
            offset += 5 + length
        
        return records
    
    def extract_tls_handshake(self) -> Dict[str, Optional[TLSHandshake]]:
        """
        提取所有 TLS 握手消息
        返回: {
            'client_hello': TLSHandshake,
            'server_hello': TLSHandshake,
            'encrypted_extensions': TLSHandshake,
            'certificate': TLSHandshake,
            'certificate_verify': TLSHandshake,
            'client_finished': TLSHandshake,
            'server_finished': TLSHandshake
        }
        """
        result = {
            'client_hello': None,
            'server_hello': None,
            'encrypted_extensions': None,  # EncryptedExtensions (type 8)
            'certificate': None,
            'certificate_verify': None,
            'client_finished': None,
            'server_finished': None
        }
        
        print(f"\n[解析] 开始处理 {len(self.packets)} 个数据包...")
        
        for i, packet in enumerate(self.packets):
            layers = self.get_layers(packet)
            if not layers:
                print(f"[调试] 数据包 {i+1}: 无法获取 layers")
                continue
            
            # 检查是否有 TLS 层
            tls_layer = self.find_layer(layers, 'tls')
            if not tls_layer:
                print(f"[调试] 数据包 {i+1}: 未找到 TLS 层")
                continue
            
            # 从原始数据解析（最可靠的方法）
            raw_bytes = self.get_raw_tls_data(layers)
            if not raw_bytes:
                print(f"[警告] 数据包 {i+1}: 无法获取原始 TLS 数据")
                continue
            
            # 检查是否是 TLS 数据
            if len(raw_bytes) < 5:
                print(f"[警告] 数据包 {i+1}: TLS 数据太短 ({len(raw_bytes)} bytes)")
                continue
            
            content_type = raw_bytes[0]
            
            # 处理 Handshake 记录 (content_type == 22)
            if content_type == 22:
                print(f"[调试] 数据包 {i+1}: 找到 TLS Handshake 数据 ({len(raw_bytes)} bytes)")
                
                # 解析所有 TLS records
                records = self.parse_tls_records(raw_bytes)
                
                print(f"[调试] 数据包 {i+1}: 解析到 {len(records)} 个 TLS records")
                
                for record_idx, record in enumerate(records):
                    handshake_type = record.get('handshake_type')
                    if handshake_type is None:
                        print(f"[调试] 数据包 {i+1}, Record {record_idx+1}: 不是 Handshake 消息")
                        continue
                    
                    print(f"[调试] 数据包 {i+1}, Record {record_idx+1}: Handshake Type = {handshake_type}")
                    
                    # ClientHello (type 1)
                    if handshake_type == 1 and result['client_hello'] is None:
                        result['client_hello'] = self._extract_client_hello(record, tls_layer)
                        print(f"[✓] 数据包 {i+1}: 找到 ClientHello")
                    
                    # ServerHello (type 2)
                    elif handshake_type == 2 and result['server_hello'] is None:
                        result['server_hello'] = self._extract_server_hello(record, tls_layer)
                        print(f"[✓] 数据包 {i+1}: 找到 ServerHello")
                    
                    # EncryptedExtensions (type 8)
                    elif handshake_type == 8 and result['encrypted_extensions'] is None:
                        result['encrypted_extensions'] = TLSHandshake(
                            handshake_type=8,
                            raw_bytes=record['data']
                        )
                        print(f"[✓] 数据包 {i+1}: 找到 EncryptedExtensions")
                    
                    # Certificate (type 11)
                    elif handshake_type == 11 and result['certificate'] is None:
                        result['certificate'] = TLSHandshake(
                            handshake_type=11,
                            raw_bytes=record['data']
                        )
                        print(f"[✓] 数据包 {i+1}: 找到 Certificate")
                    
                    # CertificateVerify (type 15)
                    elif handshake_type == 15 and result['certificate_verify'] is None:
                        result['certificate_verify'] = TLSHandshake(
                            handshake_type=15,
                            raw_bytes=record['data']
                        )
                        print(f"[✓] 数据包 {i+1}: 找到 CertificateVerify")
                    
                    # Finished (type 20)
                    elif handshake_type == 20:
                        if result['server_finished'] is None:
                            result['server_finished'] = TLSHandshake(
                                handshake_type=20,
                                raw_bytes=record['data']
                            )
                            print(f"[✓] 数据包 {i+1}: 找到 Server Finished")
                        elif result['client_finished'] is None:
                            result['client_finished'] = TLSHandshake(
                                handshake_type=20,
                                raw_bytes=record['data']
                            )
                            print(f"[✓] 数据包 {i+1}: 找到 Client Finished")
            
            # 处理 Application Data 记录 (content_type == 23)
            # 在 TLS 1.3 中，EncryptedExtensions、Certificate、CertificateVerify、Finished 可能被加密
            elif content_type == 23:
                print(f"[调试] 数据包 {i+1}: 找到 TLS Application Data ({len(raw_bytes)} bytes)")
                print(f"[警告] 数据包 {i+1}: Application Data 需要解密才能提取握手消息")
                print(f"       提示: 如果这些消息被加密，需要提供密钥日志文件才能解密")
                print(f"       当前 JSON 解析器不支持解密，建议使用 PCAPNG 解析器（支持密钥日志文件）")
                # 注意：JSON 解析器目前不支持解密，因为需要密钥日志文件
                # 如果 JSON 数据中有解密后的数据，应该已经在 Handshake 记录中了
                continue
            else:
                print(f"[调试] 数据包 {i+1}: Content Type = {content_type} (不是 Handshake 或 Application Data)")
                continue
        
        # 打印摘要
        print(f"\n[摘要] 提取结果:")
        for key, value in result.items():
            status = "✓" if value else "✗"
            print(f"  {status} {key}: {value is not None}")
        
        # 检查是否有缺失的消息
        missing_messages = [key for key, value in result.items() if value is None]
        if missing_messages:
            print(f"\n[警告] 以下消息未找到: {', '.join(missing_messages)}")
            print(f"       可能的原因:")
            print(f"       1. 这些消息在 JSON 数据中不存在")
            print(f"       2. 这些消息被加密为 Application Data，需要密钥日志文件才能解密")
            print(f"       3. 建议使用 PCAPNG 解析器（支持密钥日志文件）来提取加密的握手消息")
        
        return result
    
    def _extract_client_hello(self, record: Dict, tls_layer: Dict) -> TLSHandshake:
        """提取 ClientHello 信息"""
        raw_bytes = record['data']
        
        # 从原始数据解析
        client_random = None
        session_id = None
        cipher_suite = None
        
        if len(raw_bytes) >= 38:
            # Handshake header: type(1) + length(3) = 4 bytes
            # ClientHello: version(2) + random(32) + session_id_len(1) + ...
            offset = 4  # 跳过 handshake header
            
            if len(raw_bytes) >= offset + 34:
                # version (2 bytes) - 跳过
                # random (32 bytes)
                client_random = raw_bytes[offset + 2:offset + 34]
                
                # session_id_length (1 byte)
                if len(raw_bytes) >= offset + 35:
                    session_id_len = raw_bytes[offset + 34]
                    if session_id_len > 0 and len(raw_bytes) >= offset + 35 + session_id_len:
                        session_id = raw_bytes[offset + 35:offset + 35 + session_id_len]
        
        # 尝试从 JSON 中获取额外信息
        extensions = None
        records = self.get_all_records(tls_layer)
        for r in records:
            handshake = self.get_field(r, 'tls.handshake')
            if handshake:
                extensions = self.get_field(handshake, 'extensions')
                if extensions:
                    break
        
        return TLSHandshake(
            handshake_type=1,
            raw_bytes=raw_bytes,
            client_random=client_random,
            session_id=session_id,
            cipher_suite=cipher_suite,
            extensions=extensions
        )
    
    def _extract_server_hello(self, record: Dict, tls_layer: Dict) -> TLSHandshake:
        """提取 ServerHello 信息"""
        raw_bytes = record['data']
        
        # 从原始数据解析
        server_random = None
        session_id = None
        cipher_suite = None
        
        if len(raw_bytes) >= 38:
            # Handshake header: type(1) + length(3) = 4 bytes
            # ServerHello: version(2) + random(32) + session_id_len(1) + ...
            offset = 4  # 跳过 handshake header
            
            if len(raw_bytes) >= offset + 34:
                # version (2 bytes) - 跳过
                # random (32 bytes)
                server_random = raw_bytes[offset + 2:offset + 34]
                
                # session_id_length (1 byte)
                if len(raw_bytes) >= offset + 35:
                    session_id_len = raw_bytes[offset + 34]
                    if session_id_len > 0 and len(raw_bytes) >= offset + 35 + session_id_len:
                        session_id = raw_bytes[offset + 35:offset + 35 + session_id_len]
                    
                    # cipher_suite (2 bytes)
                    if len(raw_bytes) >= offset + 35 + session_id_len + 2:
                        cipher_suite = struct.unpack('>H', raw_bytes[offset + 35 + session_id_len:offset + 35 + session_id_len + 2])[0]
        
        return TLSHandshake(
            handshake_type=2,
            raw_bytes=raw_bytes,
            server_random=server_random,
            session_id=session_id,
            cipher_suite=cipher_suite
        )


# ============================================================================
# PCAPNG 处理（使用 scapy 或 pyshark）
# ============================================================================

try:
    import scapy.all as scapy
    # 尝试加载 TLS 层（如果可用）
    try:
        from scapy.contrib.tls import TLS
        SCAPY_TLS_AVAILABLE = True
    except ImportError:
        SCAPY_TLS_AVAILABLE = False
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    SCAPY_TLS_AVAILABLE = False
    print("⚠️  scapy 未安装，无法直接处理 PCAPNG 文件")
    print("   安装方法: pip install scapy")

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False
    print("⚠️  pyshark 未安装，无法使用 pyshark 处理 PCAPNG 文件")
    print("   安装方法: pip install pyshark")


class PCAPNGParser:
    """
    使用 scapy 或 pyshark 直接解析 PCAPNG 文件
    """
    
    def __init__(self, pcap_file: Union[str, Path], use_pyshark: bool = False, ssl_key_log_file: Optional[Union[str, Path]] = None):
        self.pcap_file = Path(pcap_file)
        self.use_pyshark = use_pyshark
        self.ssl_key_log_file = Path(ssl_key_log_file) if ssl_key_log_file else None
        self.chrome_keys = {}  # 存储从密钥日志文件读取的密钥
        
        if use_pyshark:
            if not PYSHARK_AVAILABLE:
                raise ImportError("pyshark 未安装，请运行: pip install pyshark")
            self._init_pyshark()
        else:
            if not SCAPY_AVAILABLE:
                raise ImportError("scapy 未安装，请运行: pip install scapy")
            self._init_scapy()
        
        # 如果提供了密钥日志文件，读取密钥
        if self.ssl_key_log_file and self.ssl_key_log_file.exists():
            self._load_ssl_keys()
    
    def _init_scapy(self):
        """使用 scapy 初始化"""
        print(f"✓ 使用 scapy 加载: {self.pcap_file}")
        self.packets = scapy.rdpcap(str(self.pcap_file))
        print(f"✓ 已加载 {len(self.packets)} 个数据包")
    
    def _init_pyshark(self):
        """使用 pyshark 初始化"""
        print(f"✓ 使用 pyshark 加载: {self.pcap_file}")
        self.capture = pyshark.FileCapture(str(self.pcap_file))
        self.packets = list(self.capture)
        print(f"✓ 已加载 {len(self.packets)} 个数据包")
    
    def _load_ssl_keys(self):
        """从 Chrome SSL 密钥日志文件加载密钥"""
        if not self.ssl_key_log_file or not self.ssl_key_log_file.exists():
            return
        
        try:
            with open(self.ssl_key_log_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    parts = line.split()
                    if len(parts) >= 3:
                        key_type = parts[0]
                        client_random_hex = parts[1]
                        key_value_hex = parts[2]
                        
                        try:
                            client_random = bytes.fromhex(client_random_hex)
                            key_value = bytes.fromhex(key_value_hex)
                            
                            # 确保 Client Random 是 32 字节（64 个十六进制字符）
                            if len(client_random) != 32:
                                print(f"⚠️  跳过无效的 Client Random (长度: {len(client_random)} 字节): {client_random_hex[:32]}...")
                                continue
                            
                            if client_random_hex not in self.chrome_keys:
                                self.chrome_keys[client_random_hex] = {}
                            
                            self.chrome_keys[client_random_hex][key_type] = key_value
                        except ValueError as e:
                            print(f"⚠️  解析密钥行失败: {line[:80]}... (错误: {e})")
                            continue
            
            print(f"✓ 从密钥日志文件加载了 {len(self.chrome_keys)} 个会话的密钥")
            # 调试：显示加载的 Client Random
            if self.chrome_keys:
                print(f"  加载的 Client Random:")
                for i, (cr_hex, keys) in enumerate(self.chrome_keys.items(), 1):
                    print(f"    会话 {i}: {cr_hex[:32]}... (密钥类型: {list(keys.keys())})")
        except Exception as e:
            print(f"⚠️  读取密钥日志文件失败: {e}")
            import traceback
            traceback.print_exc()
    
    def _decrypt_application_data(self, encrypted_data: bytes, handshake_traffic_secret: bytes, 
                                   is_client: bool, sequence_number: int = 0, debug: bool = False) -> Optional[bytes]:
        """
        解密 TLS 1.3 Application Data 记录
        
        Args:
            encrypted_data: 加密的数据（包括记录头和 GCM tag）
            handshake_traffic_secret: Handshake Traffic Secret
            is_client: 是否为客户端数据
            sequence_number: 序列号（用于生成 IV）
            debug: 是否输出调试信息
        
        Returns:
            解密后的明文，如果解密失败返回 None
        """
        try:
            # 导入必要的模块
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from tls_hkdf import hkdf_expand_label
            
            # 派生密钥和 IV
            # 对于 TLS_AES_128_GCM_SHA256: key_length=16, iv_length=12
            key_length = 16
            iv_length = 12
            
            write_key = hkdf_expand_label(handshake_traffic_secret, "key", b"", key_length, 'sha256')
            write_iv_base = hkdf_expand_label(handshake_traffic_secret, "iv", b"", iv_length, 'sha256')
            
            # TLS 1.3 IV 构造：使用 XOR（根据 RFC 8446 Section 5.3）
            # IV = write_iv_base XOR (sequence_number 作为 8 字节大端序，然后右对齐到IV长度)
            # 序列号是 8 字节，IV 是 12 字节，所以右对齐：IV 的前 4 字节保持不变，后 8 字节与序列号 XOR
            sequence_bytes = struct.pack('>Q', sequence_number)  # 8 字节大端序
            # 右对齐：IV 的前 4 字节保持不变，后 8 字节与序列号 XOR
            write_iv = write_iv_base[:4] + bytes(a ^ b for a, b in zip(write_iv_base[4:], sequence_bytes))
            
            if debug:
                print(f"[调试] 解密参数:")
                print(f"  - sequence_number: {sequence_number}")
                print(f"  - write_iv_base: {write_iv_base.hex()}")
                print(f"  - write_iv: {write_iv.hex()}")
                print(f"  - write_key: {write_key.hex()}")
            
            # 创建 AES-GCM 解密器
            aesgcm = AESGCM(write_key)
            
            # TLS 1.3 记录格式：ContentType(1) + LegacyVersion(2) + Length(2) = 5字节
            # additional_data 是记录头（不包括加密数据）
            if len(encrypted_data) < 5:
                if debug:
                    print(f"[调试] 记录太短: {len(encrypted_data)} bytes")
                return None
            
            content_type = encrypted_data[0]
            legacy_version = encrypted_data[1:3]
            record_length = struct.unpack('>H', encrypted_data[3:5])[0]
            
            if debug:
                print(f"[调试] 记录头:")
                print(f"  - content_type: {content_type} (0x{content_type:02x})")
                print(f"  - legacy_version: {legacy_version.hex()}")
                print(f"  - record_length: {record_length}")
                print(f"  - encrypted_data 总长度: {len(encrypted_data)} bytes")
            
            # additional_data 是记录头
            additional_data = encrypted_data[:5]
            
            # ciphertext_with_tag 是加密数据（不包括记录头）
            ciphertext_with_tag = encrypted_data[5:]
            
            if debug:
                print(f"[调试] 解密数据:")
                print(f"  - additional_data: {additional_data.hex()}")
                print(f"  - ciphertext_with_tag 长度: {len(ciphertext_with_tag)} bytes")
                print(f"  - ciphertext_with_tag (前32字节): {ciphertext_with_tag[:32].hex()}")
            
            # 解密
            plaintext = aesgcm.decrypt(write_iv, ciphertext_with_tag, additional_data)
            
            if debug:
                print(f"[调试] 解密成功!")
                print(f"  - plaintext 长度: {len(plaintext)} bytes")
                print(f"  - plaintext (前32字节): {plaintext[:32].hex()}")
            
            return plaintext
            
        except Exception as e:
            # 解密失败，返回 None
            if debug:
                print(f"[调试] 解密失败: {e}")
                import traceback
                traceback.print_exc()
            return None
    
    def extract_tls_handshake(self) -> Dict[str, Optional[TLSHandshake]]:
        """提取 TLS 握手消息"""
        result = {
            'client_hello': None,
            'server_hello': None,
            'encrypted_extensions': None,  # EncryptedExtensions (type 8)
            'certificate': None,
            'certificate_verify': None,
            'client_finished': None,
            'server_finished': None
        }
        
        if self.use_pyshark:
            return self._extract_with_pyshark(result)
        else:
            return self._extract_with_scapy(result)
    
    def _parse_tls_records(self, raw_bytes: bytes) -> List[Dict]:
        """从原始字节解析所有 TLS records（辅助方法）"""
        records = []
        offset = 0
        
        while offset < len(raw_bytes):
            # TLS Record Header: Content Type (1) + Version (2) + Length (2) = 5 bytes
            if offset + 5 > len(raw_bytes):
                break
            
            content_type = raw_bytes[offset]
            version = raw_bytes[offset + 1:offset + 3]
            length = struct.unpack('>H', raw_bytes[offset + 3:offset + 5])[0]
            
            if offset + 5 + length > len(raw_bytes):
                break
            
            record_data = raw_bytes[offset + 5:offset + 5 + length]
            
            record = {
                'content_type': content_type,
                'version': version,
                'length': length,
                'data': record_data,
                'handshake_type': None
            }
            
            # 如果是 Handshake 消息 (content_type = 22)
            if content_type == 22 and len(record_data) >= 4:
                handshake_type = record_data[0]
                handshake_length = struct.unpack('>I', b'\x00' + record_data[1:4])[0]
                record['handshake_type'] = handshake_type
                record['handshake_length'] = handshake_length
            
            records.append(record)
            offset += 5 + length
        
        return records
    
    def _extract_client_hello_from_record(self, record: Dict) -> TLSHandshake:
        """从 record 提取 ClientHello 信息（辅助方法）"""
        raw_bytes = record['data']
        
        # 从原始数据解析
        client_random = None
        session_id = None
        
        if len(raw_bytes) >= 38:
            # Handshake header: type(1) + length(3) = 4 bytes
            # ClientHello: version(2) + random(32) + session_id_len(1) + ...
            offset = 4  # 跳过 handshake header
            
            if len(raw_bytes) >= offset + 34:
                # version (2 bytes) - 跳过
                # random (32 bytes)
                client_random = raw_bytes[offset + 2:offset + 34]
                
                # session_id_length (1 byte)
                if len(raw_bytes) >= offset + 35:
                    session_id_len = raw_bytes[offset + 34]
                    if session_id_len > 0 and len(raw_bytes) >= offset + 35 + session_id_len:
                        session_id = raw_bytes[offset + 35:offset + 35 + session_id_len]
        
        return TLSHandshake(
            handshake_type=1,
            raw_bytes=raw_bytes,
            client_random=client_random,
            session_id=session_id
        )
    
    def _extract_server_hello_from_record(self, record: Dict) -> TLSHandshake:
        """从 record 提取 ServerHello 信息（辅助方法）"""
        raw_bytes = record['data']
        
        # 从原始数据解析
        server_random = None
        session_id = None
        cipher_suite = None
        
        if len(raw_bytes) >= 38:
            # Handshake header: type(1) + length(3) = 4 bytes
            # ServerHello: version(2) + random(32) + session_id_len(1) + ...
            offset = 4  # 跳过 handshake header
            
            if len(raw_bytes) >= offset + 34:
                # version (2 bytes) - 跳过
                # random (32 bytes)
                server_random = raw_bytes[offset + 2:offset + 34]
                
                # session_id_length (1 byte)
                if len(raw_bytes) >= offset + 35:
                    session_id_len = raw_bytes[offset + 34]
                    if session_id_len > 0 and len(raw_bytes) >= offset + 35 + session_id_len:
                        session_id = raw_bytes[offset + 35:offset + 35 + session_id_len]
                    
                    # cipher_suite (2 bytes)
                    if len(raw_bytes) >= offset + 35 + session_id_len + 2:
                        cipher_suite = struct.unpack('>H', raw_bytes[offset + 35 + session_id_len:offset + 35 + session_id_len + 2])[0]
        
        return TLSHandshake(
            handshake_type=2,
            raw_bytes=raw_bytes,
            server_random=server_random,
            session_id=session_id,
            cipher_suite=cipher_suite
        )
    
    def _extract_with_scapy(self, result: Dict) -> Dict:
        """使用 scapy 提取（直接从 TCP payload 解析 TLS，支持分片重组）"""
        print(f"\n[解析] 使用 scapy 处理 {len(self.packets)} 个数据包...")
        
        # 调试标志
        debug = False
        
        # TCP 流重组：按 stream 分组，重组分片
        # 使用 (src_ip, src_port, dst_ip, dst_port) 作为 stream ID
        tcp_streams = {}  # {stream_id: [(packet_idx, packet, direction)]}
        
        for i, packet in enumerate(self.packets):
            if packet.haslayer(scapy.TCP) and packet.haslayer(scapy.IP):
                tcp = packet[scapy.TCP]
                ip = packet[scapy.IP]
                
                # 创建双向 stream ID（确保同一连接的两个方向使用同一个 stream）
                stream_id_1 = f"{ip.src}_{tcp.sport}_{ip.dst}_{tcp.dport}"
                stream_id_2 = f"{ip.dst}_{tcp.dport}_{ip.src}_{tcp.sport}"
                stream_id = stream_id_1 if stream_id_1 < stream_id_2 else stream_id_2
                
                # 判断方向（客户端到服务器还是服务器到客户端）
                direction = 'client_to_server' if tcp.sport < tcp.dport else 'server_to_client'
                
                if stream_id not in tcp_streams:
                    tcp_streams[stream_id] = []
                tcp_streams[stream_id].append((i, packet, direction))
        
        # 处理每个 TCP 流（处理所有流，合并结果）
        for stream_id, packets in tcp_streams.items():
            print(f"\n[调试] 处理 TCP 流 {stream_id}: {len(packets)} 个数据包")
            
            # 按数据包顺序排序（使用 packet index）
            packets.sort(key=lambda x: x[0])
            
            # 重组 TCP payload（按顺序拼接）
            reassembled_payload = b""
            for packet_idx, packet, direction in packets:
                # 获取 TCP payload
                packet_payload = None
                
                # 方法1: 使用 Raw 层（如果有）
                if packet.haslayer(scapy.Raw):
                    raw = packet[scapy.Raw]
                    packet_payload = bytes(raw.load)
                
                # 方法2: 直接从 TCP payload 获取
                elif packet.haslayer(scapy.TCP):
                    tcp = packet[scapy.TCP]
                    if tcp.payload:
                        try:
                            if isinstance(tcp.payload, bytes):
                                packet_payload = tcp.payload
                            elif hasattr(tcp.payload, 'load'):
                                packet_payload = bytes(tcp.payload.load)
                            else:
                                packet_payload = bytes(tcp.payload)
                        except Exception as e:
                            print(f"[调试] 数据包 {packet_idx+1}: TCP payload 转换失败: {e}")
                
                if packet_payload:
                    reassembled_payload += packet_payload
            
            # 处理重组后的 payload
            if len(reassembled_payload) > 0:
                print(f"[调试] TCP 流 {stream_id}: 重组后总长度 {len(reassembled_payload)} bytes")
                
                # 查找 TLS Handshake 数据
                offset = 0
                handshake_record_count = 0
                application_record_count = 0
                # 跟踪序列号（每个方向独立）
                server_sequence = 0
                client_sequence = 0
                # 跟踪是否找到了 ServerHello（用于判断方向）
                found_server_hello = False
                found_server_finished = False
                while offset < len(reassembled_payload):
                    # 查找 TLS Record (所有类型)
                    if offset + 5 > len(reassembled_payload):
                        break
                    
                    content_type = reassembled_payload[offset]
                    # Content Type: 20=ChangeCipherSpec, 21=Alert, 22=Handshake, 23=Application
                    if content_type not in [20, 21, 22, 23]:
                        offset += 1
                        continue
                    
                    # 打印所有 TLS record 类型以便调试
                    content_type_names = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "Application"}
                    if content_type == 22:  # 只处理 Handshake 类型
                        handshake_record_count += 1
                    
                        # 找到 TLS Handshake，解析 record
                        version = reassembled_payload[offset + 1:offset + 3]
                        length = struct.unpack('>H', reassembled_payload[offset + 3:offset + 5])[0]
                        
                        if offset + 5 + length > len(reassembled_payload):
                            # 数据不完整，需要更多数据包
                            print(f"[调试] TCP 流 {stream_id}: TLS record 不完整，需要更多数据 (offset={offset}, length={length}, total={len(reassembled_payload)})")
                            break
                        
                        record_data = reassembled_payload[offset + 5:offset + 5 + length]
                        
                        # 一个 TLS Handshake record 可能包含多个 handshake 消息
                        # 需要循环处理所有 handshake 消息
                        handshake_offset = 0
                        while handshake_offset < len(record_data):
                            # 检查是否还有 handshake 消息
                            if handshake_offset + 4 > len(record_data):
                                break
                            
                            handshake_type = record_data[handshake_offset]
                            handshake_length = struct.unpack('>I', b'\x00' + record_data[handshake_offset + 1:handshake_offset + 4])[0]
                            
                            handshake_type_names = {
                                1: "ClientHello", 2: "ServerHello", 11: "Certificate",
                                15: "CertificateVerify", 20: "Finished"
                            }
                            handshake_name = handshake_type_names.get(handshake_type, f"Unknown({handshake_type})")
                            # 只在找到新的握手消息时输出日志
                            if handshake_type == 1 and result['client_hello'] is None:
                                print(f"[调试] TCP 流 {stream_id}: 找到 Handshake Type = {handshake_type} ({handshake_name}), Length = {handshake_length}, offset in record = {handshake_offset}")
                            elif handshake_type == 2 and result['server_hello'] is None:
                                print(f"[调试] TCP 流 {stream_id}: 找到 Handshake Type = {handshake_type} ({handshake_name}), Length = {handshake_length}, offset in record = {handshake_offset}")
                            
                            # 确保 handshake 消息完整
                            if handshake_offset + 4 + handshake_length > len(record_data):
                                print(f"[调试] TCP 流 {stream_id}: Handshake 消息不完整 (需要 {handshake_offset + 4 + handshake_length} bytes, 只有 {len(record_data)} bytes)")
                                break
                            
                            # 提取完整的 handshake 消息
                            handshake_bytes = record_data[handshake_offset:handshake_offset + 4 + handshake_length]
                            
                            # ClientHello (type 1)
                            if handshake_type == 1:
                                if result['client_hello'] is None:
                                    record = {
                                        'content_type': 22,
                                        'version': version,
                                        'length': length,
                                        'data': handshake_bytes,
                                        'handshake_type': 1
                                    }
                                    result['client_hello'] = self._extract_client_hello_from_record(record)
                                    print(f"[✓] TCP 流 {stream_id}: 找到 ClientHello ({len(handshake_bytes)} bytes)")
                                else:
                                    print(f"[调试] TCP 流 {stream_id}: 跳过重复的 ClientHello")
                            
                            # ServerHello (type 2)
                            elif handshake_type == 2:
                                if result['server_hello'] is None:
                                    record = {
                                        'content_type': 22,
                                        'version': version,
                                        'length': length,
                                        'data': handshake_bytes,
                                        'handshake_type': 2
                                    }
                                    result['server_hello'] = self._extract_server_hello_from_record(record)
                                    found_server_hello = True  # 标记找到了 ServerHello
                                    print(f"[✓] TCP 流 {stream_id}: 找到 ServerHello ({len(handshake_bytes)} bytes)")
                                else:
                                    print(f"[调试] TCP 流 {stream_id}: 跳过重复的 ServerHello")
                            
                            # Certificate (type 11)
                            elif handshake_type == 11:
                                if result['certificate'] is None:
                                    result['certificate'] = TLSHandshake(
                                        handshake_type=11,
                                        raw_bytes=handshake_bytes
                                    )
                                    print(f"[✓] TCP 流 {stream_id}: 找到 Certificate ({len(handshake_bytes)} bytes)")
                                else:
                                    print(f"[调试] TCP 流 {stream_id}: 跳过重复的 Certificate")
                            
                            # CertificateVerify (type 15)
                            elif handshake_type == 15:
                                if result['certificate_verify'] is None:
                                    result['certificate_verify'] = TLSHandshake(
                                        handshake_type=15,
                                        raw_bytes=handshake_bytes
                                    )
                                    print(f"[✓] TCP 流 {stream_id}: 找到 CertificateVerify ({len(handshake_bytes)} bytes)")
                                else:
                                    print(f"[调试] TCP 流 {stream_id}: 跳过重复的 CertificateVerify")
                            
                            # Finished (type 20)
                            elif handshake_type == 20:
                                # 根据方向判断是 Server Finished 还是 Client Finished
                                # 通常 Server Finished 在 Client Finished 之前
                                if result['server_finished'] is None:
                                    result['server_finished'] = TLSHandshake(
                                        handshake_type=20,
                                        raw_bytes=handshake_bytes
                                    )
                                    print(f"[✓] TCP 流 {stream_id}: 找到 Server Finished ({len(handshake_bytes)} bytes)")
                                elif result['client_finished'] is None:
                                    result['client_finished'] = TLSHandshake(
                                        handshake_type=20,
                                        raw_bytes=handshake_bytes
                                    )
                                    print(f"[✓] TCP 流 {stream_id}: 找到 Client Finished ({len(handshake_bytes)} bytes)")
                                else:
                                    print(f"[调试] TCP 流 {stream_id}: 找到额外的 Finished 消息，但已存在 server 和 client finished")
                            
                            # 其他握手消息类型
                            else:
                                print(f"[调试] TCP 流 {stream_id}: 未处理的握手消息类型 {handshake_type} ({handshake_name})")
                            
                            # 移动到下一个 handshake 消息
                            handshake_offset += 4 + handshake_length
                        
                        # 移动到下一个 TLS record
                        offset += 5 + length
                    else:
                        # 不是 Handshake 类型，检查并跳过
                        version = reassembled_payload[offset + 1:offset + 3]
                        length = struct.unpack('>H', reassembled_payload[offset + 3:offset + 5])[0]
                        
                        if offset + 5 + length > len(reassembled_payload):
                            print(f"[调试] TCP 流 {stream_id}: {content_type_names.get(content_type, f'Unknown({content_type})')} record 不完整，需要更多数据 (offset={offset}, length={length}, total={len(reassembled_payload)})")
                            break
                        
                        # 对于 Application Data，检查是否可能是加密的握手消息
                        # 在 TLS 1.3 中，握手消息在握手阶段应该是明文的（在 Handshake 记录中）
                        # 但在某些情况下，握手消息可能被加密（使用 Handshake Traffic Secret）
                        if content_type == 23:  # Application Data
                            application_record_count += 1
                            record_data = reassembled_payload[offset + 5:offset + 5 + length]
                            
                            # 检查是否已经找到了所有需要的握手消息
                            # 如果已经找到，就跳过后续的解密尝试（避免冗余）
                            all_handshakes_found = (
                                result.get('client_hello') is not None and
                                result.get('server_hello') is not None and
                                result.get('certificate') is not None and
                                result.get('certificate_verify') is not None and
                                result.get('client_finished') is not None and
                                result.get('server_finished') is not None
                            )
                            
                            # 如果已经找到所有需要的握手消息，跳过后续的解密尝试
                            if all_handshakes_found:
                                # 静默跳过，不输出日志
                                offset += 5 + length
                                continue
                            
                            # 尝试解密 Application Data（如果提供了密钥日志文件）
                            decrypted = None
                            if self.chrome_keys and result.get('client_hello'):
                                ch = result['client_hello']
                                ch_random_hex = ch.client_random.hex() if ch.client_random else None
                                
                                # 只在第一次查找密钥时输出调试信息
                                if ch_random_hex and ch_random_hex not in self.chrome_keys:
                                    print(f"[调试] TCP 流 {stream_id}: 查找匹配的密钥")
                                    print(f"  Client Random: {ch_random_hex}")
                                    print(f"  密钥日志中的会话数: {len(self.chrome_keys)}")
                                    print(f"  ✗ 未找到匹配的密钥")
                                    # 显示所有可用的 Client Random
                                    print(f"  可用的 Client Random:")
                                    for cr_hex in self.chrome_keys.keys():
                                        print(f"    - {cr_hex}")
                                    # 检查是否有相似的（前32个字符）
                                    similar = [cr for cr in self.chrome_keys.keys() if cr[:32] == ch_random_hex[:32]]
                                    if similar:
                                        print(f"  找到相似的 Client Random (前32字符匹配): {len(similar)} 个")
                                
                                if ch_random_hex and ch_random_hex in self.chrome_keys:
                                    session_keys = self.chrome_keys[ch_random_hex]
                                    
                                    # 根据是否找到 ServerHello 来判断方向
                                    # 如果找到了 ServerHello，之后的 Application Data 通常是服务器发送的
                                    # 如果找到了 Server Finished，之后的 Application Data 通常是客户端发送的
                                    # 注意：在 TLS 1.3 中，序列号是按每个加密记录递增的，每个方向独立维护
                                    is_server_record = found_server_hello and not found_server_finished
                                    
                                    # 调试：显示当前记录信息
                                    if debug:
                                        print(f"[调试] 当前记录信息:")
                                        print(f"  - is_server_record: {is_server_record}")
                                        print(f"  - found_server_hello: {found_server_hello}")
                                        print(f"  - found_server_finished: {found_server_finished}")
                                        print(f"  - server_sequence: {server_sequence}")
                                        print(f"  - client_sequence: {client_sequence}")
                                    
                                    # 构造完整的记录（包括记录头）
                                    full_record = reassembled_payload[offset:offset + 5 + length]
                                    
                                    # 改进的解密策略：按优先级尝试所有密钥和序列号组合
                                    # 1. 先尝试根据方向判断的密钥（从当前序列号开始）
                                    # 2. 如果失败，尝试所有密钥（从0开始，扩大序列号范围）
                                    
                                    decrypted = None
                                    used_key_name = None
                                    used_sequence = None
                                    is_client_direction = None
                                    
                                    # 策略1: 根据方向判断，优先尝试当前方向的密钥
                                    if is_server_record:
                                        # 尝试服务器密钥
                                        for key_name, traffic_secret in [
                                            ('SERVER_TRAFFIC_SECRET_0', session_keys.get('SERVER_TRAFFIC_SECRET_0')),
                                            ('SERVER_HANDSHAKE_TRAFFIC_SECRET', session_keys.get('SERVER_HANDSHAKE_TRAFFIC_SECRET')),
                                        ]:
                                            if traffic_secret:
                                                # 从当前序列号开始尝试，最多尝试20个序列号
                                                for seq in range(server_sequence, server_sequence + 20):
                                                    decrypted = self._decrypt_application_data(
                                                        full_record, traffic_secret, is_client=False, 
                                                        sequence_number=seq, debug=False  # 减少调试输出
                                                    )
                                                    if decrypted:
                                                        used_key_name = key_name
                                                        used_sequence = seq
                                                        is_client_direction = False
                                                        server_sequence = seq + 1  # 成功解密，更新序列号
                                                        break
                                                if decrypted:
                                                    break
                                    else:
                                        # 尝试客户端密钥
                                        for key_name, traffic_secret in [
                                            ('CLIENT_TRAFFIC_SECRET_0', session_keys.get('CLIENT_TRAFFIC_SECRET_0')),
                                            ('CLIENT_HANDSHAKE_TRAFFIC_SECRET', session_keys.get('CLIENT_HANDSHAKE_TRAFFIC_SECRET')),
                                        ]:
                                            if traffic_secret:
                                                # 从当前序列号开始尝试，最多尝试20个序列号
                                                for seq in range(client_sequence, client_sequence + 20):
                                                    decrypted = self._decrypt_application_data(
                                                        full_record, traffic_secret, is_client=True, 
                                                        sequence_number=seq, debug=False  # 减少调试输出
                                                    )
                                                    if decrypted:
                                                        used_key_name = key_name
                                                        used_sequence = seq
                                                        is_client_direction = True
                                                        client_sequence = seq + 1  # 成功解密，更新序列号
                                                        break
                                                if decrypted:
                                                    break
                                    
                                    # 策略2: 如果策略1失败，尝试所有密钥（从0开始，扩大序列号范围）
                                    if not decrypted:
                                        # 尝试所有可用的密钥，按优先级排序
                                        for key_name, traffic_secret in [
                                            ('CLIENT_TRAFFIC_SECRET_0', session_keys.get('CLIENT_TRAFFIC_SECRET_0')),
                                            ('SERVER_TRAFFIC_SECRET_0', session_keys.get('SERVER_TRAFFIC_SECRET_0')),
                                            ('CLIENT_HANDSHAKE_TRAFFIC_SECRET', session_keys.get('CLIENT_HANDSHAKE_TRAFFIC_SECRET')),
                                            ('SERVER_HANDSHAKE_TRAFFIC_SECRET', session_keys.get('SERVER_HANDSHAKE_TRAFFIC_SECRET')),
                                        ]:
                                            if traffic_secret:
                                                is_client_key = 'CLIENT' in key_name
                                                
                                                # 从0开始尝试，最多尝试30个序列号
                                                # 只在第一次尝试时输出调试信息
                                                for seq in range(0, 30):
                                                    decrypted = self._decrypt_application_data(
                                                        full_record, traffic_secret, is_client=is_client_key, 
                                                        sequence_number=seq, debug=False  # 减少调试输出
                                                    )
                                                    if decrypted:
                                                        used_key_name = key_name
                                                        used_sequence = seq
                                                        is_client_direction = is_client_key
                                                        # 更新对应方向的序列号
                                                        if is_client_key:
                                                            client_sequence = seq + 1
                                                        else:
                                                            server_sequence = seq + 1
                                                        break
                                                
                                                if decrypted:
                                                    break
                                    
                                    # 如果成功解密，处理解密后的内容
                                    if decrypted:
                                        if used_key_name:
                                            print(f"[✓] TCP 流 {stream_id}: 使用 {used_key_name} 成功解密 Application Data (length={length} bytes, 序列号: {used_sequence})")
                                        else:
                                            print(f"[✓] TCP 流 {stream_id}: 成功解密 Application Data (length={length} bytes)")
                                        
                                        # 检查解密后的内容是否是握手消息
                                        if len(decrypted) >= 4:
                                            decrypted_handshake_type = decrypted[0]
                                            decrypted_handshake_length = struct.unpack('>I', b'\x00' + decrypted[1:4])[0]
                                            
                                            handshake_type_names = {
                                                1: "ClientHello", 2: "ServerHello", 8: "EncryptedExtensions",
                                                11: "Certificate", 15: "CertificateVerify", 20: "Finished"
                                            }
                                            handshake_name = handshake_type_names.get(decrypted_handshake_type, f"Unknown({decrypted_handshake_type})")
                                            
                                            # 只在找到新的握手消息时输出日志
                                            if (decrypted_handshake_type == 8 and result['encrypted_extensions'] is None) or \
                                               (decrypted_handshake_type == 11 and result['certificate'] is None) or \
                                               (decrypted_handshake_type == 15 and result['certificate_verify'] is None) or \
                                               (decrypted_handshake_type == 20 and (result['server_finished'] is None or result['client_finished'] is None)):
                                                print(f"[调试] TCP 流 {stream_id}: 解密后的握手消息类型 = {decrypted_handshake_type} ({handshake_name}), Length = {decrypted_handshake_length}")
                                            
                                            # 提取完整的握手消息
                                            if len(decrypted) >= 4 + decrypted_handshake_length:
                                                handshake_bytes = decrypted[:4 + decrypted_handshake_length]
                                                
                                                # EncryptedExtensions (type 8)
                                                if decrypted_handshake_type == 8 and result['encrypted_extensions'] is None:
                                                    result['encrypted_extensions'] = TLSHandshake(
                                                        handshake_type=8,
                                                        raw_bytes=handshake_bytes
                                                    )
                                                    print(f"[✓] TCP 流 {stream_id}: 从加密的 Application Data 中找到 EncryptedExtensions ({len(handshake_bytes)} bytes)")
                                                
                                                # Certificate (type 11)
                                                elif decrypted_handshake_type == 11 and result['certificate'] is None:
                                                    result['certificate'] = TLSHandshake(
                                                        handshake_type=11,
                                                        raw_bytes=handshake_bytes
                                                    )
                                                    print(f"[✓] TCP 流 {stream_id}: 从加密的 Application Data 中找到 Certificate ({len(handshake_bytes)} bytes)")
                                                
                                                # CertificateVerify (type 15)
                                                elif decrypted_handshake_type == 15 and result['certificate_verify'] is None:
                                                    result['certificate_verify'] = TLSHandshake(
                                                        handshake_type=15,
                                                        raw_bytes=handshake_bytes
                                                    )
                                                    print(f"[✓] TCP 流 {stream_id}: 从加密的 Application Data 中找到 CertificateVerify ({len(handshake_bytes)} bytes)")
                                                
                                                # Finished (type 20)
                                                elif decrypted_handshake_type == 20:
                                                    if result['server_finished'] is None:
                                                        result['server_finished'] = TLSHandshake(
                                                            handshake_type=20,
                                                            raw_bytes=handshake_bytes
                                                        )
                                                        found_server_finished = True  # 标记找到了 Server Finished
                                                        print(f"[✓] TCP 流 {stream_id}: 从加密的 Application Data 中找到 Server Finished ({len(handshake_bytes)} bytes)")
                                                    elif result['client_finished'] is None:
                                                        result['client_finished'] = TLSHandshake(
                                                            handshake_type=20,
                                                            raw_bytes=handshake_bytes
                                                        )
                                                        print(f"[✓] TCP 流 {stream_id}: 从加密的 Application Data 中找到 Client Finished ({len(handshake_bytes)} bytes)")
                                    
                                    # 如果解密失败，只在需要时输出日志（减少冗余输出）
                                    if not decrypted:
                                        # 只在第一次失败或长度较大时输出日志
                                        if length > 100 and application_record_count <= 3:
                                            print(f"[调试] TCP 流 {stream_id}: 跳过 Application record (length={length})，解密失败或不是握手消息")
                                else:
                                    # 只在第一次未找到密钥时输出日志
                                    if application_record_count <= 1:
                                        print(f"[调试] TCP 流 {stream_id}: 跳过 Application record (length={length})，未找到匹配的密钥")
                            else:
                                # 只在第一次或长度较大时输出日志
                                if length > 100 and application_record_count <= 1:
                                    print(f"[调试] TCP 流 {stream_id}: 跳过 Application record (length={length})，需要密钥才能解密")
                        
                        offset += 5 + length
                
                # 打印统计信息
                print(f"[调试] TCP 流 {stream_id}: 统计 - Handshake 记录: {handshake_record_count}, Application 记录: {application_record_count}")
        
        # 打印最终提取结果
        print(f"\n[摘要] 所有 TCP 流提取结果（合并后）:")
        for key, value in result.items():
            status = "✓" if value else "✗"
            if value:
                msg_type = getattr(value, 'handshake_type', 'N/A')
                msg_len = len(value.raw_bytes) if hasattr(value, 'raw_bytes') else 0
                print(f"  {status} {key}: 握手类型={msg_type}, 长度={msg_len} bytes")
            else:
                print(f"  {status} {key}: 未找到")
        
        return result
    
    def _extract_with_pyshark(self, result: Dict) -> Dict:
        """使用 pyshark 提取"""
        print(f"\n[解析] 使用 pyshark 处理 {len(self.packets)} 个数据包...")
        
        for i, packet in enumerate(self.packets):
            if hasattr(packet, 'tls'):
                tls = packet.tls
                
                # 检查握手类型
                if hasattr(tls, 'handshake_type'):
                    handshake_type = int(tls.handshake_type)
                    
                    if handshake_type == 1 and result['client_hello'] is None:
                        # ClientHello
                        raw_bytes = bytes.fromhex(packet.tcp.payload.replace(':', ''))
                        result['client_hello'] = TLSHandshake(
                            handshake_type=1,
                            raw_bytes=raw_bytes,
                            client_random=bytes.fromhex(tls.handshake_random.replace(':', '')) if hasattr(tls, 'handshake_random') else None
                        )
                        print(f"[✓] 数据包 {i+1}: 找到 ClientHello")
                    
                    elif handshake_type == 2 and result['server_hello'] is None:
                        # ServerHello
                        raw_bytes = bytes.fromhex(packet.tcp.payload.replace(':', ''))
                        result['server_hello'] = TLSHandshake(
                            handshake_type=2,
                            raw_bytes=raw_bytes,
                            server_random=bytes.fromhex(tls.handshake_random.replace(':', '')) if hasattr(tls, 'handshake_random') else None
                        )
                        print(f"[✓] 数据包 {i+1}: 找到 ServerHello")
        
        return result


# ============================================================================
# 使用示例
# ============================================================================

if __name__ == "__main__":
    # 示例1: 解析 JSON
    print("=" * 60)
    print("示例1: 解析 JSON 文件")
    print("=" * 60)
    
    try:
        parser = RobustJSONParser("capture.json")
        handshakes = parser.extract_tls_handshake()
        
        if handshakes['client_hello']:
            print(f"\nClientHello random: {handshakes['client_hello'].client_random.hex() if handshakes['client_hello'].client_random else 'N/A'}")
        if handshakes['server_hello']:
            print(f"ServerHello random: {handshakes['server_hello'].server_random.hex() if handshakes['server_hello'].server_random else 'N/A'}")
    except Exception as e:
        print(f"❌ 错误: {e}")
        import traceback
        traceback.print_exc()
    
    # 示例2: 解析 PCAPNG（如果可用）
    print("\n" + "=" * 60)
    print("示例2: 解析 PCAPNG 文件")
    print("=" * 60)
    
    if SCAPY_AVAILABLE or PYSHARK_AVAILABLE:
        try:
            pcap_parser = PCAPNGParser("capture.pcapng", use_pyshark=PYSHARK_AVAILABLE)
            handshakes = pcap_parser.extract_tls_handshake()
        except Exception as e:
            print(f"❌ 错误: {e}")
            import traceback
            traceback.print_exc()
    else:
        print("⚠️  需要安装 scapy 或 pyshark 才能处理 PCAPNG 文件")

