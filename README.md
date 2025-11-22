# TLS 1.3 握手过程演示

本项目以 Python 演示 TLS 1.3 握手的算法与数据演变，不依赖封装好的握手库。当前已完成以下四套流程：
- 0-RTT（基于 PSK 的早期数据）: `TlsDemo_0RTT.ipynb`
- 1-RTT（客户端预先发送 key_share）: `TlsDemo_1RTT.ipynb`
- 2-RTT 方式1（HelloRetryRequest）: `TlsDemo_2RTT_HelloRetryRequest.ipynb`
- 2-RTT 方式2（ServerHello 后发送客户端公钥）: `TlsDemo_2RTT_ServerHello.ipynb`

核心能力（所有流程通用）：
- ClientHello / ServerHello 构建与解析、扩展（supported_versions, supported_groups, signature_algorithms, key_share）
- X25519 / ECDHE 密钥交换与共享密钥计算
- HKDF-Extract / HKDF-Expand / HKDF-Expand-Label（Early/Handshake/Application 相关 Secret 派生）
- Transcript Hash 累积（基于 SHA-256；可切换 SHA-384）
- 服务器证书（自签，用于演示）、CertificateVerify（RSA-PSS-SHA256）、双方 Finished（HMAC）

---

## 目录结构
```
tls13/
├── README.md
├── __init__.py
├── tls_constants.py
├── tls_utils.py
├── tls_transcript.py
├── tls_extensions.py
├── tls_client_hello.py
├── tls_server_hello.py
├── tls_hkdf.py                 # HKDF 与 TLS 1.3 Label 封装
├── tls_certificates.py         # 测试证书生成与加载（自签）
├── TlsDemo_0RTT.ipynb          # 0-RTT（PSK Early Data）
├── TlsDemo_1RTT.ipynb          # 1-RTT（预先发送 key_share，推荐）
├── TlsDemo_2RTT_HelloRetryRequest.ipynb
└── TlsDemo_2RTT_ServerHello.ipynb
```

---

## 流程概览（Mermaid）

### 1-RTT（客户端预先发送 key_share）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ClientHello (含 key_share)
    S->>C: ServerHello (含 server key_share)
    Note over C,S: 双方立即计算 Shared Secret → 派生握手密钥
    S->>C: Certificate, CertificateVerify, Finished
    C->>S: Finished（可紧随发送首条应用数据）
```

### 2-RTT（方式1：HelloRetryRequest）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ClientHello（无 key_share）
    S->>C: HelloRetryRequest（要求特定组）
    C->>S: ClientHello（第二轮，含 key_share）
    S->>C: ServerHello（含 server key_share）
    Note over C,S: 双方计算 Shared Secret → 派生握手密钥
    S->>C: Certificate, CertificateVerify, Finished
    C->>S: Finished
```

### 2-RTT（方式2：ServerHello 后客户端再发公钥）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ClientHello（无 key_share）
    S->>C: ServerHello（含 server key_share）
    C->>S: ClientHello（第二轮，含 client key_share）
    Note over C,S: 双方计算 Shared Secret → 派生握手密钥
    S->>C: Certificate, CertificateVerify, Finished
    C->>S: Finished
```

### 0-RTT（PSK Early Data）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C: 已有 PSK/Session Ticket
    C->>S: ClientHello + Early Data（用 client_early_traffic_secret 加密）
    S->>C: ServerHello
    Note over C,S: 常规 ECDHE → 派生握手密钥；继续证书与 Finished
    S->>C: Certificate, CertificateVerify, Finished
    C->>S: Finished
```

---

## 各 Notebook 详细说明

### TlsDemo_1RTT.ipynb（推荐生产方案）
- ClientHello 内直接携带 `key_share`（如 X25519 公钥），服务器可立即使用。
- ServerHello 返回 server 公钥后，双方立刻计算共享密钥，进入 HKDF 派生（Handshake Secrets）。
- 后续：`Certificate`、`CertificateVerify`（RSA-PSS-SHA256）、`Finished`（HMAC），Transcript 持续累积。

### TlsDemo_2RTT_HelloRetryRequest.ipynb（2-RTT 方式1，最常见）
- 首个 ClientHello 不带 `key_share`；服务器发 `HelloRetryRequest` 指定组。
- 客户端第二轮 ClientHello 按指定组发送公钥；服务器再发 ServerHello。
- 双方计算共享密钥 → HKDF 派生握手密钥 → 证书/签名/Finished。
- Notebook 中严格区分客户端/服务器各阶段的职责，便于教学。

### TlsDemo_2RTT_ServerHello.ipynb（2-RTT 方式2）
- 客户端不发公钥；服务器直接回 `ServerHello`（含 server key_share）。
- 客户端随后第二轮 ClientHello 再发送 `key_share`（客户端公钥）。
- 其余同上：密钥交换、HKDF、证书/签名、Finished。

### TlsDemo_0RTT.ipynb（PSK Early Data）
- 依赖上一会话的 Resumption PSK：
  - `Early Secret = HKDF-Extract(0, PSK)`
  - `client_early_traffic_secret = HKDF-Expand-Label(Early Secret, "c e traffic", TranscriptHash(CH))`
- 客户端可在 ClientHello 同时发送 Early Data（示例展示密钥与明文，不做 AEAD 实装）。
- 服务器可选择接受/拒绝 0-RTT；随后仍进行常规 ECDHE、证书与 Finished 以完成握手。
- 风险提示：0-RTT 存在重放风险，仅用于幂等请求，需配合 Anti-Replay 机制。

---

## 关键实现与可切换点
- 哈希算法：Transcript Hash / HKDF 可切换 SHA-256 / SHA-384（在 `tls_transcript.py` 与 `tls_hkdf.py`）。
- 密钥交换：X25519、secp256r1/384/521（`tls_server_hello.py` 的 `generate_key_pair` 与 Notebook 中的 `compute_shared_secret`）。
- 证书与签名：演示使用 RSA 自签证书与 RSA-PSS-SHA256；可扩展 ECDSA/Ed25519。
- HKDF 标签：`tls_hkdf.py` 提供标准 `HKDF-Expand-Label` 与分层派生函数（Early/Handshake/Application）。

---

## 术语与字段速查表（表格）

### 常用握手字段

| 名称 | 含义 | 所在消息/阶段 | 示例/格式 | 适用流程 |
|---|---|---|---|---|
| client_random | 客户端随机数，长度32字节 | ClientHello | 32字节十六进制，如 `63c4...e128` | 1-RTT / 2-RTT / 0-RTT |
| server_random | 服务器随机数，长度32字节 | ServerHello（或HRR为全0） | 32字节十六进制，如 `f228...98e9`；HRR为全0 | 1-RTT / 2-RTT |
| key_share (client) | 客户端密钥交换公钥条目（组+公钥） | ClientHello 的 key_share 扩展 | 组: `x25519` 等；公钥长度依组（x25519为32字节） | 1-RTT；2-RTT在第二轮CH发送 |
| key_share (server) | 服务器密钥交换公钥条目（组+公钥） | ServerHello 的 key_share 扩展 | 同上 | 1-RTT / 2-RTT |
| supported_groups | 客户端支持的椭圆曲线/组列表 | ClientHello 扩展 | 例如 `[x25519, secp256r1, secp384r1]` | 全流程 |
| cipher_suites | 支持/选择的密码套件 | CH/SH | 例如 `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384` | 全流程 |
| signature_algorithms | 客户端支持的签名算法列表 | ClientHello 扩展 | 如 `rsa_pss_rsae_sha256`、`ecdsa_secp256r1_sha256`、`ed25519` | 全流程 |
| supported_versions | 支持/选择的TLS版本 | CH/SH 扩展 | 本演示为 TLS 1.3 | 全流程 |
| HelloRetryRequest (HRR) | 特殊的“ServerHello”形态，random 全0，用于要求客户端重试并携带指定组的 key_share | 2-RTT（方式1） | 随机数全0；包含 `supported_versions`、`key_share(仅组)` 等 | 2-RTT（HRR） |

### HKDF/密钥派生与Transcript

| 名称 | 含义 | 公式/来源 | 示例/备注 | 适用流程 |
|---|---|---|---|---|
| Transcript Hash | 当前已累积握手消息的哈希 | `TH = Hash(handshakes_so_far)` | 演示采用 SHA-256；不同阶段取值不同 | 全流程 |
| Early Secret | 早期密钥（0-RTT/PSK） | `HKDF-Extract(0, PSK)` | 0-RTT 用于早期数据派生 | 0-RTT |
| client_early_traffic_secret | 客户端早期流量密钥 | `HKDF-Expand-Label(Early, "c e traffic", TH(CH))` | 用于加密早期数据（示例未实现AEAD） | 0-RTT |
| derived_secret | 过渡密钥 | `HKDF-Expand-Label(Early, "derived", "")` | 用于导出 Handshake Secret | 全流程 |
| handshake_secret | 握手阶段主密钥 | `HKDF-Extract(derived_secret, shared_secret)` | 基于 ECDHE 共享密钥 | 全流程 |
| client_hs_traffic_secret | 客户端握手流量密钥 | `HKDF-Expand-Label(handshake_secret, "c hs traffic", TH)` | 用于后续握手消息加密/HMAC | 全流程 |
| server_hs_traffic_secret | 服务器握手流量密钥 | `HKDF-Expand-Label(handshake_secret, "s hs traffic", TH)` | 同上 | 全流程 |
| finished_key | Finished 校验用密钥 | `HKDF-Expand-Label(traffic_secret, "finished", "")` | 用于 HMAC Finished | 全流程 |
| master_secret | 主密钥（握手完成后） | `HKDF-Extract(derived_for_master, 0)` | 进一步派生应用流量密钥 | 全流程 |
| client_ap_traffic_secret | 客户端应用流量密钥 | `HKDF-Expand-Label(master_secret, "c ap traffic", TH)` | 用于客户端应用数据加密 | 全流程 |
| server_ap_traffic_secret | 服务器应用流量密钥 | `HKDF-Expand-Label(master_secret, "s ap traffic", TH)` | 用于服务器应用数据加密 | 全流程 |

---

## HKDF 标签字符串说明

### 标签字符串是协议预定义的

在 TLS 1.3 密钥派生过程中使用的所有标签字符串（如 `"derived"`、`"c ap traffic"`、`"s hs traffic"` 等）都是 **TLS 1.3 协议规范（RFC 8446）预定义的**，**不需要客户端和服务器协商**。

### 为什么不需要协商？

1. **协议标准化**：所有 TLS 1.3 实现必须使用相同的标签字符串，确保不同实现之间的互操作性。
2. **保证确定性**：标签是 HKDF 密钥派生上下文的一部分，固定标签确保相同输入总是产生相同输出。
3. **简化实现**：不需要额外的协商协议，降低实现复杂度。
4. **提高安全性**：固定标签减少因标签错误导致的安全风险。

### 标签格式与使用

在 `HKDF-Expand-Label` 函数中，实际使用的标签格式为：

```
"tls13 " + label
```

例如：
- `"derived"` → 实际使用 `"tls13 derived"`
- `"c ap traffic"` → 实际使用 `"tls13 c ap traffic"`
- `"s hs traffic"` → 实际使用 `"tls13 s hs traffic"`

代码实现（见 `tls_hkdf.py` 第 113 行）：
```python
tls13_label = b"tls13 " + label.encode('ascii')
```

### 标准标签列表

根据 TLS 1.3 RFC 8446 Section 7.1，主要标签定义如下：

| 标签 | 用途 | 使用场景 | 示例代码位置 |
|------|------|----------|--------------|
| `"derived"` | 派生过渡密钥 | 从 Early Secret 或 Handshake Secret 派生过渡密钥 | `derive_handshake_secret()`、`derive_master_secret()` |
| `"c hs traffic"` | 客户端握手流量密钥 | 客户端握手消息加密/HMAC | `derive_handshake_traffic_secret(is_client=True)` |
| `"s hs traffic"` | 服务器握手流量密钥 | 服务器握手消息加密/HMAC | `derive_handshake_traffic_secret(is_client=False)` |
| `"c ap traffic"` | 客户端应用流量密钥 | 客户端应用数据加密 | `derive_application_traffic_secret(is_client=True)` |
| `"s ap traffic"` | 服务器应用流量密钥 | 服务器应用数据加密 | `derive_application_traffic_secret(is_client=False)` |
| `"finished"` | Finished 消息密钥 | HMAC Finished 消息 | `hkdf_expand_label(traffic_secret, "finished", b"", ...)` |
| `"c e traffic"` | 客户端早期流量密钥 | 0-RTT 早期数据加密 | 0-RTT 流程中使用 |

### 客户端与服务器的使用方式

客户端和服务器根据各自的角色使用对应的标签：

```python
# 客户端侧
client_label = "c hs traffic"  # 客户端握手流量密钥
client_label = "c ap traffic"  # 客户端应用流量密钥

# 服务器侧
server_label = "s hs traffic"  # 服务器握手流量密钥
server_label = "s ap traffic"  # 服务器应用流量密钥
```

在代码中（`tls_hkdf.py` 第 183、239 行）：
```python
# 握手流量密钥
label = "c hs traffic" if is_client else "s hs traffic"

# 应用流量密钥
label = "c ap traffic" if is_client else "s ap traffic"
```

### 实现注意事项

1. **标签必须完全匹配**：标签字符串必须与 RFC 8446 规范完全一致，包括大小写和空格。
2. **标签是硬编码的**：在实现中，这些标签应该硬编码在代码中，而不是通过协商获取。
3. **前缀自动添加**：`HKDF-Expand-Label` 函数会自动添加 `"tls13 "` 前缀，调用时只需提供标签本身。

### 参考规范

- **RFC 8446 Section 7.1**：Key Derivation
- **RFC 8446 Section 4.4.4**：Finished
- **RFC 8446 Section 4.6.1**：Early Data Indication

---

## 各流程关键数据表

### 1-RTT（客户端预先发送 key_share）

| 阶段/消息 | 关键字段 | 备注 |
|---|---|---|
| ClientHello | client_random、cipher_suites、supported_groups、signature_algorithms、key_share(客户端公钥) | 客户端预先发送公钥，服务器可直接使用 |
| ServerHello | server_random、cipher_suite(已选)、key_share(服务器公钥) | 双方立即计算 ECDHE 共享密钥 |
| 密钥派生 | handshake_secret、client/server_hs_traffic_secret | 基于 ServerHello 后的 Transcript Hash |
| 服务器侧 | Certificate、CertificateVerify、Finished | 使用 server_hs_traffic_secret/finished_key |
| 客户端侧 | 验证证书与签名、Client Finished | 使用 client_hs_traffic_secret/finished_key |

参考 notebook：`TlsDemo_1RTT.ipynb`

### 2-RTT（方式1：HelloRetryRequest）

| 阶段/消息 | 关键字段 | 备注 |
|---|---|---|
| ClientHello(1) | client_random、supported_groups（无 key_share） | 初次不发公钥 |
| HelloRetryRequest | random 全0、supported_versions、key_share(仅指定组) | 要求客户端按指定组发送公钥；不计入 Transcript |
| ClientHello(2) | 与(1)相同 client_random、key_share(客户端公钥) | 第二轮携带公钥，加入 Transcript |
| ServerHello | server_random、cipher_suite、key_share(服务器公钥) | 之后进入密钥派生 |
| 密钥派生与后续 | handshake_secret、traffic_secrets、证书/签名/双方 Finished | 同 1-RTT |

参考 notebook：`TlsDemo_2RTT_HelloRetryRequest.ipynb`

### 2-RTT（方式2：ServerHello 后客户端再发公钥）

| 阶段/消息 | 关键字段 | 备注 |
|---|---|---|
| ClientHello | client_random、supported_groups（无 key_share） | 初次不发公钥 |
| ServerHello | server_random、cipher_suite、key_share(服务器公钥) | 服务器先发公钥 |
| ClientHello(2) | key_share(客户端公钥) | 客户端随后发送公钥（第二轮 CH） |
| 密钥计算/派生 | shared_secret、handshake_secret、traffic_secrets | 与其他流程一致 |
| 后续消息 | 证书、CertificateVerify、双方 Finished | 同 1-RTT |

参考 notebook：`TlsDemo_2RTT_ServerHello.ipynb`

### 0-RTT（PSK Early Data）

| 阶段/消息 | 关键字段 | 备注 |
|---|---|---|
| ClientHello | client_random、（演示未严格封装）PSK/early_data 指示 | 依赖会话票据导出的 PSK |
| Early Secret/Traffic | Early Secret、client_early_traffic_secret | 客户端可发送 Early Data（演示不实现 AEAD） |
| 常规握手 | ServerHello → ECDHE → Handshake Secrets | 后续与 1-RTT 相同 |

参考 notebook：`TlsDemo_0RTT.ipynb`

---

## 校验点（Checklist）
- ClientHello/ServerHello 字节布局与扩展展示
- 双方公私钥长度、共享密钥一致性校验
- Transcript Hash 各阶段值
- Early/Handshake/Application Secrets 的十六进制展示
- Finished 的 HMAC 展示与时序正确性

---

## 开发与运行
1. 安装依赖：`pip install cryptography`
2. 在 `tls13/` 目录内逐个运行 Notebook（建议顺序：1-RTT → 2-RTT（HRR/ServerHello）→ 0-RTT）。
3. 若需切换哈希算法或曲线，请按文件注释切换常量与参数。

---

## 说明
本仓库用于教学演示，若用于生产环境：
- 严格遵循 RFC 8446 完整消息格式与状态机；
- 实现 AEAD（AES-GCM/ChaCha20-Poly1305）并进行密钥与 nonce 管理；
- 引入 0-RTT Anti-Replay 防护；
- 完整的证书链校验与算法协商策略。

