"""
TLS 1.3 ClientHello 消息构建模块
"""

import secrets
from typing import List, Optional, Tuple
try:
    from .tls_constants import (
        HANDSHAKE_TYPE_CLIENT_HELLO, TLS_VERSION_1_2, CIPHER_SUITES,
        COMPRESSION_METHOD_NULL
    )
    from .tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24
    from .tls_extensions import (
        build_extension_supported_versions,
        build_extension_supported_groups,
        build_extension_signature_algorithms,
        build_extension_signature_algorithms_cert,
        build_extension_key_share,
        build_extension_key_share_empty,
        build_extension_server_name,
        build_extension_alpn,
        build_extension_psk_key_exchange_modes
    )
except ImportError:
    from tls_constants import (
        HANDSHAKE_TYPE_CLIENT_HELLO, TLS_VERSION_1_2, CIPHER_SUITES,
        COMPRESSION_METHOD_NULL
    )
    from tls_utils import to_bytes_uint8, to_bytes_uint16, to_bytes_uint24
    from tls_extensions import (
        build_extension_supported_versions,
        build_extension_supported_groups,
        build_extension_signature_algorithms,
        build_extension_signature_algorithms_cert,
        build_extension_key_share,
        build_extension_key_share_empty,
        build_extension_server_name,
        build_extension_alpn,
        build_extension_psk_key_exchange_modes
    )


def generate_client_random() -> bytes:
    """
    生成客户端随机数（32字节）
    TLS 1.3要求使用密码学安全的随机数生成器
    
    Returns:
        32字节的随机数
    """
    return secrets.token_bytes(32)


def build_client_hello(
    client_random: bytes,
    cipher_suites: List[str],
    supported_groups: List[str],
    signature_algorithms: List[str],
    signature_algorithms_cert: List[str],
    session_id: Optional[bytes] = None,
    key_share_group: Optional[str] = None,
    key_share_public_key: Optional[bytes] = None,
    key_share_entries: Optional[List[Tuple[str, bytes]]] = None,
    supported_versions: Optional[List[int]] = None,
    server_name: Optional[str] = None,
    alpn_protocols: Optional[List[str]] = None,
    psk_key_exchange_modes: Optional[List[int]] = None
) -> bytes:
    """
    构建完整的ClientHello握手消息
    
    Args:
        client_random: 客户端随机数（32字节）
        cipher_suites: 支持的密码套件列表
        supported_groups: 支持的密钥交换组列表
        signature_algorithms: 支持的签名算法列表
        signature_algorithms_cert: 支持的证书签名算法列表
        session_id: 会话ID（可选，用于会话恢复）
        key_share_group: 密钥共享的组（可选）
        key_share_public_key: 密钥共享的公钥（可选）
        supported_versions: 支持的TLS版本列表（可选）
        server_name: SNI（Server Name Indication）域名（可选）
        alpn_protocols: 应用层协议列表（ALPN，可选）
        psk_key_exchange_modes: PSK密钥交换模式（可选）
    
    Returns:
        ClientHello握手消息的字节表示
    """
    # 1. 协议版本（2字节）- 为了兼容性，发送TLS 1.2的版本号
    legacy_version = to_bytes_uint16(TLS_VERSION_1_2)
    
    # 2. 随机数（32字节）
    random = client_random
    
    # 3. 会话ID（1字节长度 + 会话ID数据，如果没有则为空）
    if session_id:
        session_id_data = to_bytes_uint8(len(session_id)) + session_id
    else:
        session_id_data = to_bytes_uint8(0)  # 空会话ID
    
    # 4. 密码套件列表（2字节长度 + 密码套件列表，每个2字节）
    cipher_suites_data = b''.join([to_bytes_uint16(CIPHER_SUITES[cs]) for cs in cipher_suites])
    cipher_suites_field = to_bytes_uint16(len(cipher_suites_data)) + cipher_suites_data
    
    # 5. 压缩方法列表（1字节长度 + 压缩方法列表，每个1字节）
    # TLS 1.3实际上不使用压缩，但为了兼容性仍然发送
    compression_methods = to_bytes_uint8(1) + to_bytes_uint8(COMPRESSION_METHOD_NULL)
    
    # 6. 扩展字段列表
    extensions = []
    
    # supported_versions 扩展（必须）
    extensions.append(build_extension_supported_versions(supported_versions))
    
    # supported_groups 扩展（必须）
    extensions.append(build_extension_supported_groups(supported_groups))
    
    # signature_algorithms 扩展（必须）
    extensions.append(build_extension_signature_algorithms(signature_algorithms))
    
    # signature_algorithms_cert 扩展（可选，但推荐）
    extensions.append(build_extension_signature_algorithms_cert(signature_algorithms_cert))
    
    # key_share 扩展（可选，可以预先发送或留空）
    if key_share_entries:
        extensions.append(build_extension_key_share([(grp, pub) for grp, pub in key_share_entries]))
    elif key_share_group and key_share_public_key:
        extensions.append(build_extension_key_share(key_share_group, key_share_public_key))
    else:
        extensions.append(build_extension_key_share_empty())

    # server_name 扩展（可选）
    if server_name:
        extensions.append(build_extension_server_name(server_name))

    # ALPN 扩展（可选）
    if alpn_protocols:
        extensions.append(build_extension_alpn(alpn_protocols))

    # psk_key_exchange_modes 扩展（可选）
    if psk_key_exchange_modes:
        extensions.append(build_extension_psk_key_exchange_modes(psk_key_exchange_modes))
    
    # 扩展字段总长度（2字节）+ 所有扩展字段
    extensions_data = b''.join(extensions)
    extensions_field = to_bytes_uint16(len(extensions_data)) + extensions_data
    
    # 组装ClientHello消息体
    client_hello_body = (
        legacy_version +
        random +
        session_id_data +
        cipher_suites_field +
        compression_methods +
        extensions_field
    )
    
    # 握手消息格式：
    # 消息类型(1字节) + 消息长度(3字节) + 消息体
    handshake_type = to_bytes_uint8(HANDSHAKE_TYPE_CLIENT_HELLO)
    handshake_length = to_bytes_uint24(len(client_hello_body))
    
    client_hello = handshake_type + handshake_length + client_hello_body
    
    return client_hello


def parse_client_hello(client_hello: bytes) -> dict:
    """
    解析ClientHello消息，提取客户端发送的信息
    
    Args:
        client_hello: ClientHello消息字节
    
    Returns:
        包含解析结果的字典，包含：
        - legacy_version: 协议版本
        - client_random: 客户端随机数
        - session_id: 会话ID
        - cipher_suites: 支持的密码套件ID列表
        - supported_versions: 支持的版本（扩展）
        - supported_groups: 支持的组（扩展）
        - key_share: key_share扩展（包含客户端公钥）
        - extensions: 所有扩展字段
    """
    import struct
    
    try:
        from .tls_extensions import (
            parse_extensions, parse_extension_supported_versions,
            parse_extension_supported_groups, parse_extension_key_share
        )
    except ImportError:
        from tls_extensions import (
            parse_extensions, parse_extension_supported_versions,
            parse_extension_supported_groups, parse_extension_key_share
        )
    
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
