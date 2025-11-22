"""
TLS 1.3 ServerHello 消息构建模块
"""

import secrets
from typing import List, Optional, Tuple
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePublicKey, EllipticCurvePrivateKey
)
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, SECP384R1, SECP521R1
from cryptography.hazmat.backends import default_backend

try:
    from .tls_constants import (
        HANDSHAKE_TYPE_SERVER_HELLO, TLS_VERSION_1_2, CIPHER_SUITES, CIPHER_SUITES_REVERSE,
        NAMED_GROUPS, NAMED_GROUPS_REVERSE
    )
    from .tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24
    from .tls_extensions import (
        build_extension_supported_versions,
        build_extension_key_share_server,
        parse_extension_supported_versions,
        parse_extension_supported_groups,
        parse_extension_key_share
    )
except ImportError:
    from tls_constants import (
        HANDSHAKE_TYPE_SERVER_HELLO, TLS_VERSION_1_2, CIPHER_SUITES, CIPHER_SUITES_REVERSE,
        NAMED_GROUPS, NAMED_GROUPS_REVERSE
    )
    from tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24
    from tls_extensions import (
        build_extension_supported_versions,
        build_extension_key_share_server,
        parse_extension_supported_versions,
        parse_extension_supported_groups,
        parse_extension_key_share
    )


def generate_server_random() -> bytes:
    """
    生成服务器随机数（32字节）
    TLS 1.3要求使用密码学安全的随机数生成器
    
    Returns:
        32字节的随机数
    """
    return secrets.token_bytes(32)


def select_cipher_suite(client_cipher_suites: List[int]) -> Tuple[int, str]:
    """
    服务器选择密码套件（从客户端支持的列表中选择）
    
    Args:
        client_cipher_suites: 客户端支持的密码套件ID列表
    
    Returns:
        (密码套件ID, 密码套件名称) 元组
    """
    # 优先选择顺序：AES_256_GCM > CHACHA20 > AES_128_GCM
    preferred_order = [
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0x1301,  # TLS_AES_128_GCM_SHA256
    ]
    
    for cipher_id in preferred_order:
        if cipher_id in client_cipher_suites:
            cipher_name = CIPHER_SUITES_REVERSE.get(cipher_id, f"Unknown(0x{cipher_id:04x})")
            return cipher_id, cipher_name
    
    # 如果都不支持，选择第一个
    if client_cipher_suites:
        cipher_id = client_cipher_suites[0]
        cipher_name = CIPHER_SUITES_REVERSE.get(cipher_id, f"Unknown(0x{cipher_id:04x})")
        return cipher_id, cipher_name
    
    raise ValueError("客户端没有提供支持的密码套件")


def select_supported_group(client_groups: List[int]) -> Tuple[int, str]:
    """
    服务器选择密钥交换组（从客户端支持的组中选择）
    
    Args:
        client_groups: 客户端支持的组ID列表
    
    Returns:
        (组ID, 组名称) 元组
    """
    # 优先选择顺序：x25519 > secp256r1 > secp384r1
    preferred_order = [
        0x001d,  # x25519
        0x0017,  # secp256r1
        0x0018,  # secp384r1
    ]
    
    for group_id in preferred_order:
        if group_id in client_groups:
            group_name = NAMED_GROUPS_REVERSE.get(group_id, f"Unknown(0x{group_id:04x})")
            return group_id, group_name
    
    # 如果都不支持，选择第一个
    if client_groups:
        group_id = client_groups[0]
        group_name = NAMED_GROUPS_REVERSE.get(group_id, f"Unknown(0x{group_id:04x})")
        return group_id, group_name
    
    raise ValueError("客户端没有提供支持的组")


def generate_key_pair(group_name: str) -> Tuple[bytes, bytes]:
    """
    生成密钥交换密钥对
    
    Args:
        group_name: 组名称，如 'x25519' 或 'secp256r1'
    
    Returns:
        (私钥字节, 公钥字节) 元组
    """
    if group_name == 'x25519':
        # X25519密钥对生成
        private_key = x25519.X25519PrivateKey.generate()
        public_key = private_key.public_key()
        
        private_bytes = private_key.private_bytes_raw()
        public_bytes = public_key.public_bytes_raw()
        
        return private_bytes, public_bytes
    
    elif group_name in ['secp256r1', 'secp384r1', 'secp521r1']:
        # ECDHE密钥对生成
        from cryptography.hazmat.primitives.asymmetric import ec
        
        if group_name == 'secp256r1':
            curve = SECP256R1()
        elif group_name == 'secp384r1':
            curve = SECP384R1()
        else:  # secp521r1
            curve = SECP521R1()
        
        private_key = ec.generate_private_key(curve, default_backend())
        public_key = private_key.public_key()
        
        # 获取私钥和公钥的原始字节
        private_bytes = private_key.private_numbers().private_value.to_bytes(
            (private_key.curve.key_size + 7) // 8, 'big'
        )
        
        # 公钥格式：未压缩点格式（04 + X + Y）
        public_numbers = public_key.public_numbers()
        x_bytes = public_numbers.x.to_bytes((public_key.curve.key_size + 7) // 8, 'big')
        y_bytes = public_numbers.y.to_bytes((public_key.curve.key_size + 7) // 8, 'big')
        public_bytes = b'\x04' + x_bytes + y_bytes
        
        return private_bytes, public_bytes
    
    else:
        raise ValueError(f"不支持的组: {group_name}")


def build_server_hello(
    server_random: bytes,
    cipher_suite: int,
    selected_group: str,
    server_public_key: bytes
) -> bytes:
    """
    构建完整的ServerHello握手消息
    
    Args:
        server_random: 服务器随机数（32字节）
        cipher_suite: 选中的密码套件ID
        selected_group: 选中的组名称，如 'x25519'
        server_public_key: 服务器公钥字节
    
    Returns:
        ServerHello握手消息的字节表示
    """
    # 1. 协议版本（2字节）- 为了兼容性，发送TLS 1.2的版本号
    legacy_version = to_bytes_uint16(TLS_VERSION_1_2)
    
    # 2. 随机数（32字节）
    random = server_random
    
    # 3. 会话ID（1字节长度 + 空会话ID，TLS 1.3不使用会话ID）
    session_id_data = to_bytes_uint8(0)  # 空会话ID
    
    # 4. 选中的密码套件（2字节）
    cipher_suite_field = to_bytes_uint16(cipher_suite)
    
    # 5. 压缩方法（1字节）- TLS 1.3不使用压缩
    compression_method = to_bytes_uint8(0x00)  # NULL
    
    # 6. 扩展字段列表
    extensions = []
    
    # supported_versions 扩展（必须）- 确认使用TLS 1.3
    extensions.append(build_extension_supported_versions())
    
    # key_share 扩展（必须）- 包含服务器公钥
    extensions.append(build_extension_key_share_server(selected_group, server_public_key))
    
    # 扩展字段总长度（2字节）+ 所有扩展字段
    extensions_data = b''.join(extensions)
    extensions_field = to_bytes_uint16(len(extensions_data)) + extensions_data
    
    # 组装ServerHello消息体
    server_hello_body = (
        legacy_version +
        random +
        session_id_data +
        cipher_suite_field +
        compression_method +
        extensions_field
    )
    
    # 握手消息格式：
    # 消息类型(1字节) + 消息长度(3字节) + 消息体
    handshake_type = to_bytes_uint8(HANDSHAKE_TYPE_SERVER_HELLO)
    handshake_length = to_bytes_uint24(len(server_hello_body))
    
    server_hello = handshake_type + handshake_length + server_hello_body
    
    return server_hello


def parse_client_hello(client_hello: bytes) -> dict:
    """
    解析ClientHello消息，提取服务器需要的信息
    
    Args:
        client_hello: ClientHello消息字节
    
    Returns:
        包含解析结果的字典
    """
    import struct
    
    # 跳过握手消息头（4字节）
    body = client_hello[4:]
    offset = 0
    
    # 协议版本（2字节）
    legacy_version = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 随机数（32字节）
    client_random = body[offset:offset+32]
    offset += 32
    
    # 会话ID长度（1字节）
    session_id_len = body[offset]
    offset += 1
    
    # 会话ID（变长）
    if session_id_len > 0:
        session_id = body[offset:offset+session_id_len]
        offset += session_id_len
    else:
        session_id = None
    
    # 密码套件列表长度（2字节）
    cipher_suites_len = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 密码套件列表
    cipher_suites = []
    for i in range(0, cipher_suites_len, 2):
        cipher_id = struct.unpack_from('!H', body, offset + i)[0]
        cipher_suites.append(cipher_id)
    offset += cipher_suites_len
    
    # 压缩方法列表长度（1字节）
    compression_len = body[offset]
    offset += 1
    
    # 压缩方法（跳过）
    offset += compression_len
    
    # 扩展字段长度（2字节）
    extensions_len = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 解析扩展字段
    extensions_data = body[offset:offset+extensions_len]
    from tls_extensions import parse_extensions
    extensions = parse_extensions(extensions_data)
    
    # 提取关键信息
    supported_versions = None
    supported_groups = None
    key_share = None
    
    for ext in extensions:
        if ext['type'] == 0x002b:  # supported_versions
            supported_versions = parse_extension_supported_versions(ext['data'])
        elif ext['type'] == 0x000a:  # supported_groups
            supported_groups = parse_extension_supported_groups(ext['data'])
        elif ext['type'] == 0x0033:  # key_share
            key_share = parse_extension_key_share(ext['data'])
    
    return {
        'legacy_version': legacy_version,
        'client_random': client_random,
        'session_id': session_id,
        'cipher_suites': cipher_suites,
        'supported_versions': supported_versions,
        'supported_groups': supported_groups,
        'key_share': key_share,
        'extensions': extensions
    }


def parse_server_hello(server_hello: bytes) -> dict:
    """
    解析ServerHello消息，提取客户端需要的信息
    
    Args:
        server_hello: ServerHello消息字节
    
    Returns:
        包含解析结果的字典，包含：
        - legacy_version: 协议版本
        - server_random: 服务器随机数
        - session_id: 会话ID（TLS 1.3中通常为空）
        - cipher_suite: 选中的密码套件ID
        - supported_versions: 支持的版本（扩展）
        - key_share: key_share扩展（包含服务器公钥）
        - extensions: 所有扩展字段
    """
    import struct
    
    # 跳过握手消息头（4字节）
    body = server_hello[4:]
    offset = 0
    
    # 协议版本（2字节）
    legacy_version = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 随机数（32字节）
    server_random = body[offset:offset+32]
    offset += 32
    
    # 会话ID长度（1字节）
    session_id_len = body[offset]
    offset += 1
    
    # 会话ID（变长，TLS 1.3中通常为空）
    if session_id_len > 0:
        session_id = body[offset:offset+session_id_len]
        offset += session_id_len
    else:
        session_id = None
    
    # 密码套件（2字节）
    cipher_suite = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 压缩方法（1字节）
    compression_method = body[offset]
    offset += 1
    
    # 扩展字段长度（2字节）
    extensions_len = struct.unpack_from('!H', body, offset)[0]
    offset += 2
    
    # 解析扩展字段
    extensions_data = body[offset:offset+extensions_len]
    try:
        from .tls_extensions import parse_extensions, parse_extension_supported_versions, parse_extension_key_share
    except ImportError:
        from tls_extensions import parse_extensions, parse_extension_supported_versions, parse_extension_key_share
    
    extensions = parse_extensions(extensions_data)
    
    # 提取关键信息
    supported_versions = None
    key_share = None
    
    for ext in extensions:
        if ext['type'] == 0x002b:  # supported_versions
            supported_versions = parse_extension_supported_versions(ext['data'])
        elif ext['type'] == 0x0033:  # key_share
            key_share = parse_extension_key_share(ext['data'])
    
    return {
        'legacy_version': legacy_version,
        'server_random': server_random,
        'session_id': session_id,
        'cipher_suite': cipher_suite,
        'compression_method': compression_method,
        'supported_versions': supported_versions,
        'key_share': key_share,
        'extensions': extensions
    }
