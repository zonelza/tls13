"""
TLS 工具函数
用于数据打包、解包和格式转换
"""

import struct
from typing import Tuple


# ============================================================================
# 数据打包函数
# ============================================================================

def to_bytes_uint8(value: int) -> bytes:
    """将8位无符号整数转换为字节（大端序）"""
    return struct.pack('!B', value)


def to_bytes_uint16(value: int) -> bytes:
    """将16位无符号整数转换为字节（大端序）"""
    return struct.pack('!H', value)


def to_bytes_uint24(value: int) -> bytes:
    """将24位无符号整数转换为字节（3字节，大端序）"""
    return struct.pack('!I', value)[1:]  # 取后3字节


def to_bytes_uint32(value: int) -> bytes:
    """将32位无符号整数转换为字节（大端序）"""
    return struct.pack('!I', value)


# ============================================================================
# 数据解包函数
# ============================================================================

def from_bytes_uint8(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """从字节中读取8位无符号整数，返回(值, 新偏移量)"""
    value = struct.unpack_from('!B', data, offset)[0]
    return value, offset + 1


def from_bytes_uint16(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """从字节中读取16位无符号整数，返回(值, 新偏移量)"""
    value = struct.unpack_from('!H', data, offset)[0]
    return value, offset + 2


def from_bytes_uint24(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """从字节中读取24位无符号整数，返回(值, 新偏移量)"""
    value = struct.unpack_from('!I', b'\x00' + data[offset:offset+3], 0)[0]
    return value, offset + 3


def from_bytes_uint32(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """从字节中读取32位无符号整数，返回(值, 新偏移量)"""
    value = struct.unpack_from('!I', data, offset)[0]
    return value, offset + 4


# ============================================================================
# 辅助函数
# ============================================================================

def bytes_to_hex(data: bytes, max_length: int = 64) -> str:
    """将字节转换为十六进制字符串，如果太长则截断"""
    hex_str = data.hex()
    if len(hex_str) > max_length:
        return hex_str[:max_length] + '...'
    return hex_str

