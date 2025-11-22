"""
TLS 1.3 密钥交换模块
用于密钥交换相关的计算，包括共享密钥计算
"""

from cryptography.hazmat.primitives.asymmetric import x25519, ec
from cryptography.hazmat.backends import default_backend


def compute_shared_secret(group_name: str, private_key_bytes: bytes, public_key_bytes: bytes) -> bytes:
    """
    计算共享密钥（Shared Secret）
    
    TLS 1.3 使用 ECDHE 或 X25519 进行密钥交换。
    客户端和服务器各自使用自己的私钥和对方的公钥计算共享密钥。
    由于密钥交换的数学特性，双方计算出的共享密钥是相同的。
    
    Args:
        group_name: 组名称，如 'x25519' 或 'secp256r1'
        private_key_bytes: 私钥字节（自己的私钥）
        public_key_bytes: 公钥字节（对方的公钥）
    
    Returns:
        共享密钥字节
    
    Raises:
        ValueError: 当组名称不支持或公钥格式不正确时
    
    Examples:
        >>> # 客户端计算共享密钥
        >>> client_shared_secret = compute_shared_secret(
        ...     'x25519', client_private_key, server_public_key
        ... )
        >>> 
        >>> # 服务器计算共享密钥
        >>> server_shared_secret = compute_shared_secret(
        ...     'x25519', server_private_key, client_public_key
        ... )
        >>> # client_shared_secret == server_shared_secret 应该为 True
    """
    if group_name == 'x25519':
        # X25519密钥交换计算
        # 注意：需要使用 from_private_bytes 和 from_public_bytes（不是 from_private_bytes_raw）
        private_key = x25519.X25519PrivateKey.from_private_bytes(private_key_bytes)
        public_key = x25519.X25519PublicKey.from_public_bytes(public_key_bytes)
        shared_secret = private_key.exchange(public_key)
        return shared_secret
    
    elif group_name in ['secp256r1', 'secp384r1', 'secp521r1']:
        # ECDHE密钥交换计算
        if group_name == 'secp256r1':
            curve = ec.SECP256R1()
        elif group_name == 'secp384r1':
            curve = ec.SECP384R1()
        else:  # secp521r1
            curve = ec.SECP521R1()
        
        # 从字节恢复私钥
        private_value = int.from_bytes(private_key_bytes, 'big')
        private_key = ec.derive_private_key(private_value, curve, default_backend())
        
        # 从字节恢复公钥（未压缩点格式：04 + X + Y）
        if len(public_key_bytes) < 1 or public_key_bytes[0] != 0x04:
            raise ValueError("不支持的公钥格式（ECDHE 需要未压缩点格式：0x04 + X + Y）")
        
        key_size = (curve.key_size + 7) // 8
        if len(public_key_bytes) != 1 + 2 * key_size:
            raise ValueError(
                f"公钥长度不正确: 期望 {1 + 2 * key_size} 字节（1字节格式 + {key_size}字节X + {key_size}字节Y），"
                f"实际 {len(public_key_bytes)} 字节"
            )
        
        x_bytes = public_key_bytes[1:1+key_size]
        y_bytes = public_key_bytes[1+key_size:1+2*key_size]
        
        x = int.from_bytes(x_bytes, 'big')
        y = int.from_bytes(y_bytes, 'big')
        
        public_numbers = ec.EllipticCurvePublicNumbers(x, y, curve)
        public_key = public_numbers.public_key(default_backend())
        
        # 计算共享密钥
        shared_secret = private_key.exchange(ec.ECDH(), public_key)
        return shared_secret
    
    else:
        raise ValueError(f"不支持的组: {group_name}")

