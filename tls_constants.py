"""
TLS 1.3 常量定义
根据 RFC 8446 标准定义
"""

# ============================================================================
# 握手消息类型
# ============================================================================
HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
HANDSHAKE_TYPE_SERVER_HELLO = 0x02
HANDSHAKE_TYPE_NEW_SESSION_TICKET = 0x04
HANDSHAKE_TYPE_END_OF_EARLY_DATA = 0x05
HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS = 0x08
HANDSHAKE_TYPE_CERTIFICATE = 0x0b
HANDSHAKE_TYPE_CERTIFICATE_REQUEST = 0x0d
HANDSHAKE_TYPE_CERTIFICATE_VERIFY = 0x0f
HANDSHAKE_TYPE_FINISHED = 0x14
HANDSHAKE_TYPE_KEY_UPDATE = 0x18
HANDSHAKE_TYPE_MESSAGE_HASH = 0xfe

# ============================================================================
# TLS版本号
# ============================================================================
TLS_VERSION_1_0 = 0x0301
TLS_VERSION_1_1 = 0x0302
TLS_VERSION_1_2 = 0x0303  # TLS 1.2 (用于兼容性)
TLS_VERSION_1_3 = 0x0304  # TLS 1.3

# ============================================================================
# TLS 1.3 密码套件（RFC 8446）
# ============================================================================
CIPHER_SUITES = {
    'TLS_AES_256_GCM_SHA384': 0x1302,
    'TLS_CHACHA20_POLY1305_SHA256': 0x1303,
    'TLS_AES_128_GCM_SHA256': 0x1301,
    'TLS_AES_128_CCM_8_SHA256': 0x1305,
    'TLS_AES_128_CCM_SHA256': 0x1304,
}

# 密码套件反向映射（用于查找）
CIPHER_SUITES_REVERSE = {v: k for k, v in CIPHER_SUITES.items()}

# ============================================================================
# 支持的命名组（Named Groups, RFC 8446）
# ============================================================================
NAMED_GROUPS = {
    'x25519': 0x001d,
    'secp256r1': 0x0017,
    'secp384r1': 0x0018,
    'secp521r1': 0x0019,
    'x448': 0x001e,
    'ffdhe2048': 0x0100,
    'ffdhe3072': 0x0101,
    'ffdhe4096': 0x0102,
}

# 命名组反向映射
NAMED_GROUPS_REVERSE = {v: k for k, v in NAMED_GROUPS.items()}

# ============================================================================
# 扩展类型（Extension Types, RFC 8446）
# ============================================================================
EXTENSION_TYPE = {
    'server_name': 0x0000,
    'max_fragment_length': 0x0001,
    'status_request': 0x0005,
    'supported_groups': 0x000a,  # 之前叫 elliptic_curves
    'signature_algorithms': 0x000d,
    'use_srtp': 0x000e,
    'heartbeat': 0x000f,
    'application_layer_protocol_negotiation': 0x0010,
    'signed_certificate_timestamp': 0x0012,
    'client_certificate_type': 0x0013,
    'server_certificate_type': 0x0014,
    'padding': 0x0015,
    'encrypt_then_mac': 0x0016,
    'extended_master_secret': 0x0017,
    'certificate_authorities': 0x0019,
    'oid_filters': 0x001b,
    'post_handshake_auth': 0x0019,
    'signature_algorithms_cert': 0x0032,
    'key_share': 0x0033,
    'supported_versions': 0x002b,
    'psk_key_exchange_modes': 0x002d,
    'record_size_limit': 0x001f,
    'preshared_key': 0x0029,
}

# 扩展类型反向映射
EXTENSION_TYPE_REVERSE = {v: k for k, v in EXTENSION_TYPE.items()}

# ============================================================================
# 签名算法（Signature Algorithms, RFC 8446）
# ============================================================================
SIGNATURE_SCHEMES = {
    'rsa_pkcs1_sha256': 0x0401,
    'rsa_pkcs1_sha384': 0x0501,
    'rsa_pkcs1_sha512': 0x0601,
    'ecdsa_secp256r1_sha256': 0x0403,
    'ecdsa_secp384r1_sha384': 0x0503,
    'ecdsa_secp521r1_sha512': 0x0603,
    'rsa_pss_rsae_sha256': 0x0804,
    'rsa_pss_rsae_sha384': 0x0805,
    'rsa_pss_rsae_sha512': 0x0806,
    'ed25519': 0x0807,
    'ed448': 0x0808,
    'rsa_pss_pss_sha256': 0x0809,
    'rsa_pss_pss_sha384': 0x080a,
    'rsa_pss_pss_sha512': 0x080b,
}

# 签名算法反向映射
SIGNATURE_SCHEMES_REVERSE = {v: k for k, v in SIGNATURE_SCHEMES.items()}

# ============================================================================
# 压缩方法（Compression Methods）
# ============================================================================
COMPRESSION_METHOD_NULL = 0x00
COMPRESSION_METHOD_DEFLATE = 0x01

# ============================================================================
# 内容类型（Content Type）
# ============================================================================
CONTENT_TYPE_CHANGE_CIPHER_SPEC = 0x14
CONTENT_TYPE_ALERT = 0x15
CONTENT_TYPE_HANDSHAKE = 0x16
CONTENT_TYPE_APPLICATION_DATA = 0x17
CONTENT_TYPE_HEARTBEAT = 0x18

