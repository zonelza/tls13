"""
TLS 1.3 扩展字段构建和解析模块
"""

from typing import List, Dict, Optional, Iterable, Tuple
try:
    from .tls_constants import (
        EXTENSION_TYPE, NAMED_GROUPS, SIGNATURE_SCHEMES, TLS_VERSION_1_3
    )
    from .tls_utils import (
        to_bytes_uint8, to_bytes_uint16, from_bytes_uint16
    )
except ImportError:
    from tls_constants import (
        EXTENSION_TYPE, NAMED_GROUPS, SIGNATURE_SCHEMES, TLS_VERSION_1_3
    )
    from tls_utils import (
        to_bytes_uint8, to_bytes_uint16, from_bytes_uint16
    )


# ============================================================================
# 扩展字段构建函数
# ============================================================================

def build_extension_supported_versions(versions: Optional[List[int]] = None) -> bytes:
    """
    构建 supported_versions 扩展字段
    告诉服务器客户端支持的TLS版本列表
    
    Args:
        versions: 版本列表，默认只包含TLS 1.3
    
    Returns:
        扩展字段的字节表示
    """
    if versions is None:
        versions = [TLS_VERSION_1_3]
    
    # 扩展类型 (2字节)
    ext_type = to_bytes_uint16(EXTENSION_TYPE['supported_versions'])
    
    # 扩展数据长度 (2字节)
    # 数据内容：版本列表长度(1字节) + 版本列表(每个版本2字节)
    versions_data = b''.join([to_bytes_uint16(v) for v in versions])
    ext_data = to_bytes_uint8(len(versions_data)) + versions_data
    
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_supported_groups(groups: List[str]) -> bytes:
    """
    构建 supported_groups 扩展字段
    告诉服务器客户端支持的密钥交换组
    
    Args:
        groups: 组名称列表，如 ['x25519', 'secp256r1']
    
    Returns:
        扩展字段的字节表示
    """
    ext_type = to_bytes_uint16(EXTENSION_TYPE['supported_groups'])
    
    # 组列表：每个组2字节
    groups_data = b''.join([to_bytes_uint16(NAMED_GROUPS[g]) for g in groups])
    ext_data = to_bytes_uint16(len(groups_data)) + groups_data
    
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_server_name(server_name: str) -> bytes:
    """
    构建 server_name (SNI) 扩展字段

    Args:
        server_name: 服务器域名

    Returns:
        扩展字段字节序列
    """
    host = server_name.encode('idna')
    ext_type = to_bytes_uint16(EXTENSION_TYPE['server_name'])

    server_name_entry = b''
    server_name_entry += to_bytes_uint8(0x00)  # host_name
    server_name_entry += to_bytes_uint16(len(host))
    server_name_entry += host

    server_name_list = to_bytes_uint16(len(server_name_entry)) + server_name_entry
    ext_data = server_name_list
    ext_length = to_bytes_uint16(len(ext_data))

    return ext_type + ext_length + ext_data


def build_extension_signature_algorithms(schemes: List[str]) -> bytes:
    """
    构建 signature_algorithms 扩展字段
    告诉服务器客户端支持的签名算法
    
    Args:
        schemes: 签名算法名称列表
    
    Returns:
        扩展字段的字节表示
    """
    ext_type = to_bytes_uint16(EXTENSION_TYPE['signature_algorithms'])
    
    # 签名算法列表：每个算法2字节
    schemes_data = b''.join([to_bytes_uint16(SIGNATURE_SCHEMES[s]) for s in schemes])
    ext_data = to_bytes_uint16(len(schemes_data)) + schemes_data
    
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_signature_algorithms_cert(schemes: List[str]) -> bytes:
    """
    构建 signature_algorithms_cert 扩展字段
    告诉服务器客户端支持的证书签名算法
    
    Args:
        schemes: 签名算法名称列表
    
    Returns:
        扩展字段的字节表示
    """
    ext_type = to_bytes_uint16(EXTENSION_TYPE['signature_algorithms_cert'])
    
    schemes_data = b''.join([to_bytes_uint16(SIGNATURE_SCHEMES[s]) for s in schemes])
    ext_data = to_bytes_uint16(len(schemes_data)) + schemes_data
    
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_alpn(protocols: List[str]) -> bytes:
    """
    构建 ALPN 扩展字段

    Args:
        protocols: 协议名称列表，例如 ['h2', 'http/1.1']

    Returns:
        扩展字段字节序列
    """
    if not protocols:
        raise ValueError("ALPN 协议列表不能为空")

    ext_type = to_bytes_uint16(EXTENSION_TYPE['application_layer_protocol_negotiation'])

    protocol_list = b''
    for proto in protocols:
        encoded = proto.encode('ascii')
        if len(encoded) == 0 or len(encoded) > 255:
            raise ValueError(f"无效的 ALPN 协议: {proto}")
        protocol_list += to_bytes_uint8(len(encoded)) + encoded

    ext_data = to_bytes_uint16(len(protocol_list)) + protocol_list
    ext_length = to_bytes_uint16(len(ext_data))

    return ext_type + ext_length + ext_data


def _encode_key_share_entry(group: str, public_key: bytes) -> bytes:
    group_bytes = to_bytes_uint16(NAMED_GROUPS[group])
    key_length = to_bytes_uint16(len(public_key))
    return group_bytes + key_length + public_key


def build_extension_key_share(group, public_key: Optional[bytes] = None) -> bytes:
    """
    构建 key_share 扩展字段
    包含客户端的密钥交换公钥（可选，也可以空着等服务器请求）
    
    Args:
        group: 组名称（如 'x25519'）或 (组, 公钥) 列表
        public_key: 公钥的字节表示（当 group 为单个组名时需要）
    
    Returns:
        扩展字段的字节表示
    """
    ext_type = to_bytes_uint16(EXTENSION_TYPE['key_share'])
    
    if isinstance(group, list):
        entries_bytes = b''.join(_encode_key_share_entry(grp, key) for grp, key in group)
    else:
        if public_key is None:
            raise ValueError("需要提供 public_key")
        entries_bytes = _encode_key_share_entry(group, public_key)
    
    # 客户端密钥共享列表长度 (2字节) + 密钥共享列表
    ext_data = to_bytes_uint16(len(entries_bytes)) + entries_bytes
    
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_psk_key_exchange_modes(modes: List[int]) -> bytes:
    """
    构建 psk_key_exchange_modes 扩展字段

    Args:
        modes: 模式列表（如 [0x00, 0x01]）

    Returns:
        扩展字段字节序列
    """
    if not modes:
        raise ValueError("psk_key_exchange_modes 列表不能为空")

    ext_type = to_bytes_uint16(EXTENSION_TYPE['psk_key_exchange_modes'])
    modes_data = b''.join([to_bytes_uint8(mode) for mode in modes])
    ext_data = to_bytes_uint8(len(modes_data)) + modes_data
    ext_length = to_bytes_uint16(len(ext_data))

    return ext_type + ext_length + ext_data


def build_extension_key_share_empty() -> bytes:
    """
    构建空的 key_share 扩展字段
    客户端不预先发送公钥，等待服务器选择组后再发送
    
    Returns:
        扩展字段的字节表示
    """
    ext_type = to_bytes_uint16(EXTENSION_TYPE['key_share'])
    ext_data = to_bytes_uint16(0)  # 空的密钥共享列表
    ext_length = to_bytes_uint16(len(ext_data))
    
    return ext_type + ext_length + ext_data


def build_extension_key_share_server(group: str, public_key: bytes) -> bytes:
    """
    构建服务器的 key_share 扩展字段
    
    Args:
        group: 组名称，如 'x25519'
        public_key: 服务器公钥的字节表示
    
    Returns:
        扩展字段的字节表示
    """
    # 服务器端的key_share结构与客户端相同
    return build_extension_key_share(group, public_key)


# ============================================================================
# 扩展字段解析函数
# ============================================================================

def parse_extensions(extensions_data: bytes) -> List[Dict]:
    """
    解析扩展字段列表
    
    Args:
        extensions_data: 扩展字段的字节数据
    
    Returns:
        扩展字段列表，每个元素包含 {'type': int, 'length': int, 'data': bytes}
    """
    extensions = []
    offset = 0
    
    while offset < len(extensions_data):
        # 扩展类型 (2字节)
        ext_type, offset = from_bytes_uint16(extensions_data, offset)
        
        # 扩展长度 (2字节)
        ext_length, offset = from_bytes_uint16(extensions_data, offset)
        
        # 扩展数据
        ext_data = extensions_data[offset:offset+ext_length]
        offset += ext_length
        
        extensions.append({
            'type': ext_type,
            'length': ext_length,
            'data': ext_data
        })
    
    return extensions


def parse_extension_supported_versions(ext_data: bytes) -> List[int]:
    """
    解析 supported_versions 扩展字段
    
    Args:
        ext_data: 扩展数据
    
    Returns:
        版本列表
    """
    versions = []
    if len(ext_data) < 1:
        return versions
    
    versions_len = ext_data[0]
    offset = 1
    
    # 确保有足够的数据
    while offset + 2 <= len(ext_data):
        version, offset = from_bytes_uint16(ext_data, offset)
        versions.append(version)
    
    return versions


def parse_extension_supported_groups(ext_data: bytes) -> List[int]:
    """
    解析 supported_groups 扩展字段
    
    Args:
        ext_data: 扩展数据
    
    Returns:
        组ID列表
    """
    groups = []
    groups_len, offset = from_bytes_uint16(ext_data, 0)
    
    while offset < len(ext_data):
        group_id, offset = from_bytes_uint16(ext_data, offset)
        groups.append(group_id)
    
    return groups


def parse_extension_key_share(ext_data: bytes) -> List[Dict]:
    """解析 key_share 扩展字段（同时支持客户端、服务器、HRR 格式）。"""
    entries: List[Dict] = []

    if not ext_data:
        return entries

    # HRR: selected_group (2 bytes)
    if len(ext_data) == 2:
        group_id, _ = from_bytes_uint16(ext_data, 0)
        entries.append({'group': group_id, 'key': None})
        return entries

    # ClientHello: length-prefixed list
    total_len = int.from_bytes(ext_data[:2], 'big')
    if total_len + 2 == len(ext_data):
        offset = 2
        while offset + 4 <= len(ext_data):
            group_id, offset = from_bytes_uint16(ext_data, offset)
            key_len, offset = from_bytes_uint16(ext_data, offset)
            key_data = ext_data[offset:offset+key_len]
            offset += key_len
            entries.append({'group': group_id, 'key': key_data})
        return entries

    # ServerHello: single entry without length prefix
    offset = 0
    while offset + 4 <= len(ext_data):
        group_id, offset = from_bytes_uint16(ext_data, offset)
        key_len, offset = from_bytes_uint16(ext_data, offset)
        key_data = ext_data[offset:offset+key_len]
        offset += key_len
        entries.append({'group': group_id, 'key': key_data})

    return entries

