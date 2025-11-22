"""
TLS 1.3 HKDF (HMAC-based Key Derivation Function) 模块
用于密钥派生
"""

import hmac
import hashlib
from typing import Optional, Tuple


def hkdf_extract(salt: bytes, ikm: bytes, hash_algorithm: str = 'sha256') -> bytes:
    """
    HKDF-Extract 步骤（参考 OpenSSL 实现）
    
    HKDF-Extract(salt, IKM) -> PRK
    PRK = HMAC-Hash(salt, IKM)
    
    根据 OpenSSL tls13_enc.c 的实现：
    - 使用 EVP_PKEY_HKDF 的 EXTRACT_ONLY 模式
    - salt 作为 HKDF salt
    - ikm 作为 HKDF key
    - 输出长度 = hashlen (32 for SHA256, 48 for SHA384)
    
    Args:
        salt: 盐值（在TLS 1.3中通常是Transcript Hash或Derived Secret）
        ikm: 输入密钥材料（Input Key Material，通常是共享密钥）
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        PRK（Pseudo-Random Key），长度等于哈希长度
    """
    if hash_algorithm == 'sha256':
        hash_func = hashlib.sha256
        hash_len = 32
    elif hash_algorithm == 'sha384':
        hash_func = hashlib.sha384
        hash_len = 48
    else:
        raise ValueError(f"不支持的哈希算法: {hash_algorithm}")
    
    # 如果salt为空，使用零填充（长度为 hashlen）
    if not salt:
        salt = b'\x00' * hash_len
    
    # PRK = HMAC-Hash(salt, IKM)
    # 根据 RFC 5869，PRK 的长度等于哈希函数的输出长度
    prk = hmac.new(salt, ikm, hash_func).digest()
    
    # 验证输出长度
    if len(prk) != hash_len:
        raise ValueError(f"HKDF-Extract 输出长度错误: {len(prk)} bytes (应该是 {hash_len} bytes)")
    
    return prk


def hkdf_expand(prk: bytes, info: bytes, length: int, hash_algorithm: str = 'sha256') -> bytes:
    """
    HKDF-Expand 步骤
    
    HKDF-Expand(PRK, info, L) -> OKM
    OKM = T(1) || T(2) || ... || T(L/HashLen)
    
    Args:
        prk: 伪随机密钥（Pseudo-Random Key）
        info: 上下文和应用特定信息
        length: 输出密钥材料的长度（字节）
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        OKM（Output Key Material）
    """
    if hash_algorithm == 'sha256':
        hash_func = hashlib.sha256
        hash_len = 32
    elif hash_algorithm == 'sha384':
        hash_func = hashlib.sha384
        hash_len = 48
    else:
        raise ValueError(f"不支持的哈希算法: {hash_algorithm}")
    
    if length > 255 * hash_len:
        raise ValueError(f"输出长度过长: {length} 字节（最大: {255 * hash_len} 字节）")
    
    # T(0) = empty string
    # T(i) = HMAC-Hash(PRK, T(i-1) || info || i), i = 1, 2, ...
    okm = b''
    t = b''
    n = (length + hash_len - 1) // hash_len  # 向上取整
    
    for i in range(1, n + 1):
        # T(i) = HMAC-Hash(PRK, T(i-1) || info || i)
        t = hmac.new(prk, t + info + bytes([i]), hash_func).digest()
        okm += t
    
    # 截取到所需长度
    return okm[:length]


def hkdf_expand_label(prk: bytes, label: str, context: bytes, length: int, 
                      hash_algorithm: str = 'sha256') -> bytes:
    """
    HKDF-Expand-Label 步骤（TLS 1.3 特定）
    
    HKDF-Expand-Label(Secret, Label, Context, Length) =
        HKDF-Expand(Secret, HkdfLabel, Length)
    
    HkdfLabel = struct {
        uint16 length;              // 输出长度
        opaque label<7..255>;       // "tls13 " + Label
        opaque context<0..255>;     // 上下文
    };
    
    Args:
        prk: 伪随机密钥（Pseudo-Random Key）
        label: 标签（如 "client handshake traffic secret"）
        context: 上下文（通常是握手消息的哈希值）
        length: 输出长度（字节）
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        派生出的密钥材料
    """
    import struct
    
    # 构建 HKDF Label（完全按照 OpenSSL 的实现）
    # 根据 OpenSSL tls13_enc.c 第 72-80 行：
    # WPACKET_put_bytes_u16(&pkt, outlen)  // length (2 bytes)
    # WPACKET_start_sub_packet_u8(&pkt)    // 开始 label 子包
    # WPACKET_memcpy(&pkt, label_prefix, sizeof(label_prefix) - 1)  // "tls13 "
    # WPACKET_memcpy(&pkt, label, labellen)  // label
    # WPACKET_close(&pkt)                   // 结束 label 子包（写入 label_length）
    # WPACKET_sub_memcpy_u8(&pkt, data, datalen)  // context_length (1 byte) + context
    
    # label_len = len("tls13 ") + len(label)
    tls13_label = b"tls13 " + label.encode('ascii')
    
    # HkdfLabel = struct {
    #     uint16 length;              // 输出长度（2 bytes，大端序）
    #     uint8 label_length;         // label 长度（1 byte）
    #     opaque label[label_length];  // "tls13 " + label
    #     uint8 context_length;        // context 长度（1 byte）
    #     opaque context[context_length];  // context
    # }
    hkdf_label = struct.pack('!H', length)  # length (2 bytes, big-endian)
    hkdf_label += struct.pack('B', len(tls13_label))  # label_length (1 byte)
    hkdf_label += tls13_label  # label ("tls13 " + label)
    hkdf_label += struct.pack('B', len(context))  # context_length (1 byte)
    hkdf_label += context  # context
    
    # 调试：打印 HkdfLabel 的完整内容（用于对比 OpenSSL）
    # print(f"[调试] HkdfLabel: length={length}, label='{label}', context_len={len(context)}")
    # print(f"[调试] HkdfLabel bytes: {hkdf_label.hex()}")
    
    # HKDF-Expand(PRK, HkdfLabel, Length)
    return hkdf_expand(prk, hkdf_label, length, hash_algorithm)


def derive_secret(secret: bytes, label: str, transcript_hash: bytes,
                  hash_algorithm: str = 'sha256') -> bytes:
    """按照 TLS 1.3 规范派生命名密钥（Derive-Secret）。"""
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    return hkdf_expand_label(secret, label, transcript_hash, hash_len, hash_algorithm)


def derive_handshake_secret(shared_secret: bytes, hash_algorithm: str = 'sha256') -> bytes:
    """
    派生握手密钥（Handshake Secret）
    
    按照 TLS 1.3 规范：
    1. Early Secret = HKDF-Extract(salt=0, IKM=0)
    2. Derived Secret = HKDF-Expand-Label(Early Secret, "derived", "", HashLen)
    3. Handshake Secret = HKDF-Extract(salt=Derived Secret, IKM=Shared Secret)
    
    Args:
        shared_secret: 共享密钥（Shared Secret）
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        (early_secret, derived_secret, handshake_secret) 元组
    """
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    
    # 1. Early Secret = HKDF-Extract(salt=0, IKM=0)
    salt = b'\x00' * hash_len
    ikm = b'\x00' * hash_len
    early_secret = hkdf_extract(salt, ikm, hash_algorithm)
    
    # 2. Derived Secret = HKDF-Expand-Label(Early Secret, "derived", "", HashLen)
    # 注意：Context 应该是 Hash("")，而不是空字节串
    if hash_algorithm == 'sha256':
        empty_hash = hashlib.sha256(b'').digest()
    else:
        empty_hash = hashlib.sha384(b'').digest()
        
    derived_secret = hkdf_expand_label(early_secret, "derived", empty_hash, hash_len, hash_algorithm)
    
    # 3. Handshake Secret = HKDF-Extract(salt=Derived Secret, IKM=Shared Secret)
    handshake_secret = hkdf_extract(derived_secret, shared_secret, hash_algorithm)
    
    return early_secret, derived_secret, handshake_secret


def derive_handshake_traffic_secret(handshake_secret: bytes, transcript_hash: bytes,
                                     is_client: bool, hash_algorithm: str = 'sha256') -> bytes:
    """
    派生握手流量密钥（Handshake Traffic Secret）
    
    handshake_traffic_secret = HKDF-Expand-Label(handshake_secret, label, transcript_hash, HashLen)
    
    Args:
        handshake_secret: 握手密钥（Handshake Secret）
        transcript_hash: Transcript Hash（通常是ServerHello之后的哈希）
        is_client: 是否为客户端密钥
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        握手流量密钥（32字节 for SHA256, 48字节 for SHA384）
    """
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    
    # 派生握手流量密钥
    label = "c hs traffic" if is_client else "s hs traffic"
    handshake_traffic_secret = hkdf_expand_label(
        handshake_secret, label, transcript_hash, hash_len, hash_algorithm
    )
    
    return handshake_traffic_secret


def derive_finished_key(traffic_secret: bytes, hash_algorithm: str = 'sha256') -> bytes:
    """派生 Finished 消息使用的 finished_key。"""
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    return hkdf_expand_label(traffic_secret, "finished", b'', hash_len, hash_algorithm)


def derive_master_secret(handshake_secret: bytes, transcript_hash: bytes,
                         hash_algorithm: str = 'sha256') -> bytes:
    """
    派生主密钥（Master Secret）
    
    按照 TLS 1.3 规范：
    1. Derived Secret = HKDF-Expand-Label(Handshake Secret, "derived", "", HashLen)
    2. Master Secret = HKDF-Extract(salt=Derived Secret, IKM=0)
    
    Args:
        handshake_secret: 握手密钥（Handshake Secret）
        transcript_hash: Transcript Hash（握手完成后的哈希）- 注意：在此步骤中实际上不使用
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        (derived_secret, master_secret) 元组
    """
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    
    # 计算 Hash("")
    if hash_algorithm == 'sha256':
        empty_hash = hashlib.sha256(b'').digest()
    else:
        empty_hash = hashlib.sha384(b'').digest()
    
    # 1. Derived Secret = HKDF-Expand-Label(Handshake Secret, "derived", "", HashLen)
    # 注意：Context 应该是 Hash("")
    derived_secret = hkdf_expand_label(handshake_secret, "derived", empty_hash, hash_len, hash_algorithm)
    
    # 2. Master Secret = HKDF-Extract(salt=Derived Secret, IKM=0)
    ikm = b'\x00' * hash_len
    master_secret = hkdf_extract(derived_secret, ikm, hash_algorithm)
    
    return derived_secret, master_secret


def derive_application_traffic_secret(master_secret: bytes, transcript_hash: bytes,
                                      is_client: bool, hash_algorithm: str = 'sha256') -> bytes:
    """
    派生应用流量密钥（Application Traffic Secret）
    
    application_traffic_secret = HKDF-Expand-Label(master_secret, label, transcript_hash, HashLen)
    
    Args:
        master_secret: 主密钥（Master Secret）
        transcript_hash: Transcript Hash（握手完成后的哈希）
        is_client: 是否为客户端密钥
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        应用流量密钥（32字节 for SHA256, 48字节 for SHA384）
    """
    hash_len = 32 if hash_algorithm == 'sha256' else 48
    
    # 派生应用流量密钥
    label = "c ap traffic" if is_client else "s ap traffic"
    application_traffic_secret = hkdf_expand_label(
        master_secret, label, transcript_hash, hash_len, hash_algorithm
    )
    
    return application_traffic_secret


def derive_traffic_key_iv(traffic_secret: bytes, key_length: int, iv_length: int,
                          hash_algorithm: str = 'sha256') -> Tuple[bytes, bytes]:
    """派生 TLS 记录层所需的密钥和 IV。"""
    key = hkdf_expand_label(traffic_secret, "key", b'', key_length, hash_algorithm)
    iv = hkdf_expand_label(traffic_secret, "iv", b'', iv_length, hash_algorithm)
    return key, iv

