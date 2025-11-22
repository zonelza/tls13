"""
TLS 1.3 Transcript Hash 计算模块
用于累积握手消息并计算哈希值
"""

import hashlib
from typing import Optional


def compute_transcript_hash(messages: bytes, hash_algorithm: str = 'sha256') -> bytes:
    """
    计算Transcript Hash（握手消息上下文哈希）
    
    TLS 1.3使用Transcript Hash来累积所有握手消息的哈希值，
    用于密钥派生和消息认证。
    
    Args:
        messages: 累积的握手消息字节
        hash_algorithm: 哈希算法，'sha256' 或 'sha384'
    
    Returns:
        Transcript Hash的字节表示
    """
    if hash_algorithm == 'sha256':
        return hashlib.sha256(messages).digest()
    elif hash_algorithm == 'sha384':
        return hashlib.sha384(messages).digest()
    else:
        raise ValueError(f"不支持的哈希算法: {hash_algorithm}")


class TranscriptHash:
    """
    Transcript Hash管理器
    用于累积握手消息并计算哈希值
    
    注意：根据 OpenSSL 的实现，使用增量哈希更新（EVP_DigestUpdate）
    我们的实现使用累积字节后一次性计算，数学上等价
    """
    
    def __init__(self, hash_algorithm: str = 'sha256'):
        """
        初始化Transcript Hash管理器
        
        Args:
            hash_algorithm: 哈希算法，'sha256' 或 'sha384'
        """
        self.hash_algorithm = hash_algorithm
        self.messages = b''  # 累积的握手消息
        # 使用增量哈希更新（模拟 OpenSSL 的 EVP_DigestUpdate）
        self._init_hash_context()
    
    def _init_hash_context(self):
        """初始化哈希上下文（模拟 OpenSSL 的 EVP_DigestInit）"""
        if self.hash_algorithm == 'sha256':
            import hashlib
            self._hash_context = hashlib.sha256()
        elif self.hash_algorithm == 'sha384':
            import hashlib
            self._hash_context = hashlib.sha384()
        else:
            raise ValueError(f"不支持的哈希算法: {self.hash_algorithm}")
    
    def add_message(self, message: bytes):
        """
        添加握手消息到Transcript
        
        Args:
            message: 握手消息的字节表示
        
        注意：模拟 OpenSSL 的 ssl3_finish_mac，立即更新哈希上下文
        """
        self.messages += message
        # 增量更新哈希上下文（模拟 OpenSSL 的 EVP_DigestUpdate）
        self._hash_context.update(message)
    
    def get_hash(self) -> bytes:
        """
        获取当前的Transcript Hash
        
        Returns:
            Transcript Hash的字节表示
        
        注意：使用当前的哈希算法计算 transcript hash
        如果哈希算法已更改，需要重新计算整个 transcript hash
        """
        # 总是使用当前的哈希算法重新计算整个 transcript hash
        # 这确保即使哈希算法已更改，也能正确计算
        # 关键：直接使用 compute_transcript_hash，不依赖 _hash_context
        # 因为 _hash_context 可能使用的是旧的哈希算法
        return compute_transcript_hash(self.messages, self.hash_algorithm)
    
    def _recompute_hash(self, new_algorithm: str) -> bytes:
        """
        重新计算 transcript hash（当哈希算法更改时）
        
        Args:
            new_algorithm: 新的哈希算法
        
        Returns:
            重新计算的 Transcript Hash
        """
        return compute_transcript_hash(self.messages, new_algorithm)
    
    def reset(self):
        """重置Transcript（用于新的握手）"""
        self.messages = b''
    
    def get_length(self) -> int:
        """获取累积的消息总长度"""
        return len(self.messages)

