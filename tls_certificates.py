"""
TLS 1.3 证书生成模块
用于生成测试用的服务器证书和客户端证书
"""

from datetime import datetime, timedelta
from typing import Tuple
from ipaddress import IPv4Address
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend


def generate_server_certificate(
    common_name: str = "localhost",
    country: str = "CN",
    state: str = "Beijing",
    locality: str = "Beijing",
    organization: str = "Test Server",
    validity_days: int = 365,
    key_size: int = 2048,
    signature_algorithm: str = "sha256"
) -> Tuple[bytes, bytes]:
    """
    生成自签名服务器证书
    
    Args:
        common_name: 证书的通用名称（通常是域名）
        country: 国家代码
        state: 州/省
        locality: 城市
        organization: 组织名称
        validity_days: 证书有效期（天数）
        key_size: RSA密钥长度（2048或4096）
        signature_algorithm: 签名算法（"sha256"或"sha384"）
    
    Returns:
        (证书PEM字节, 私钥PEM字节) 元组
    """
    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    # 构建证书主体名称
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # 选择哈希算法
    if signature_algorithm == "sha256":
        hash_algorithm = hashes.SHA256()
    elif signature_algorithm == "sha384":
        hash_algorithm = hashes.SHA384()
    else:
        raise ValueError(f"不支持的签名算法: {signature_algorithm}")
    
    # 构建证书
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=validity_days)
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName(common_name),
            x509.DNSName("localhost"),
            x509.IPAddress(IPv4Address("127.0.0.1")),
        ]),
        critical=False,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            content_commitment=False,
            data_encipherment=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
        ]),
        critical=False,
    ).sign(private_key, hash_algorithm, default_backend())
    
    # 序列化证书和私钥
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    return cert_pem, private_key_pem


def generate_client_certificate(
    common_name: str = "test-client",
    country: str = "CN",
    state: str = "Beijing",
    locality: str = "Beijing",
    organization: str = "Test Client",
    validity_days: int = 365,
    key_size: int = 2048,
    signature_algorithm: str = "sha256"
) -> Tuple[bytes, bytes]:
    """
    生成自签名客户端证书
    
    Args:
        common_name: 证书的通用名称
        country: 国家代码
        state: 州/省
        locality: 城市
        organization: 组织名称
        validity_days: 证书有效期（天数）
        key_size: RSA密钥长度（2048或4096）
        signature_algorithm: 签名算法（"sha256"或"sha384"）
    
    Returns:
        (证书PEM字节, 私钥PEM字节) 元组
    """
    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    # 构建证书主体名称
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # 选择哈希算法
    if signature_algorithm == "sha256":
        hash_algorithm = hashes.SHA256()
    elif signature_algorithm == "sha384":
        hash_algorithm = hashes.SHA384()
    else:
        raise ValueError(f"不支持的签名算法: {signature_algorithm}")
    
    # 构建证书
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=validity_days)
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            content_commitment=False,
            data_encipherment=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.CLIENT_AUTH,
        ]),
        critical=False,
    ).sign(private_key, hash_algorithm, default_backend())
    
    # 序列化证书和私钥
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    return cert_pem, private_key_pem


def generate_ca_certificate(
    common_name: str = "Test CA",
    country: str = "CN",
    state: str = "Beijing",
    locality: str = "Beijing",
    organization: str = "Test Certificate Authority",
    validity_days: int = 3650,
    key_size: int = 2048,
    signature_algorithm: str = "sha256"
) -> Tuple[bytes, bytes]:
    """
    生成CA（证书颁发机构）证书
    
    Args:
        common_name: 证书的通用名称
        country: 国家代码
        state: 州/省
        locality: 城市
        organization: 组织名称
        validity_days: 证书有效期（天数）
        key_size: RSA密钥长度（2048或4096）
        signature_algorithm: 签名算法（"sha256"或"sha384"）
    
    Returns:
        (证书PEM字节, 私钥PEM字节) 元组
    """
    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    # 构建证书主体名称
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # 选择哈希算法
    if signature_algorithm == "sha256":
        hash_algorithm = hashes.SHA256()
    elif signature_algorithm == "sha384":
        hash_algorithm = hashes.SHA384()
    else:
        raise ValueError(f"不支持的签名算法: {signature_algorithm}")
    
    # 构建CA证书
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=validity_days)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            content_commitment=False,
            data_encipherment=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    ).sign(private_key, hash_algorithm, default_backend())
    
    # 序列化证书和私钥
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    return cert_pem, private_key_pem


def save_certificate_to_file(cert_pem: bytes, filename: str):
    """
    将证书保存到文件
    
    Args:
        cert_pem: 证书PEM字节
        filename: 文件名
    """
    with open(filename, 'wb') as f:
        f.write(cert_pem)


def save_private_key_to_file(private_key_pem: bytes, filename: str):
    """
    将私钥保存到文件
    
    Args:
        private_key_pem: 私钥PEM字节
        filename: 文件名
    """
    with open(filename, 'wb') as f:
        f.write(private_key_pem)


def load_certificate_from_file(filename: str) -> x509.Certificate:
    """
    从文件加载证书
    
    Args:
        filename: 文件名
    
    Returns:
        x509.Certificate对象
    """
    with open(filename, 'rb') as f:
        cert_pem = f.read()
    
    return x509.load_pem_x509_certificate(cert_pem, default_backend())


def load_private_key_from_file(filename: str) -> rsa.RSAPrivateKey:
    """
    从文件加载私钥
    
    Args:
        filename: 文件名
    
    Returns:
        RSA私钥对象
    """
    with open(filename, 'rb') as f:
        private_key_pem = f.read()
    
    return serialization.load_pem_private_key(
        private_key_pem,
        password=None,
        backend=default_backend()
    )

