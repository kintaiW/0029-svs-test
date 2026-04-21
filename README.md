# SVS Test

GM/T 0029-2014 签名验签服务器（SVS）接口测试套件，用 Go 编写。

配套后端服务：[0029-svs-mock](https://github.com/ccasa-project/0029-svs-mock) — 纯软件模拟的 SVS HTTP 服务器。

## 功能

- **Go 测试** (`go test`) — 标准测试框架，适合 CI/集成测试
- **CLI 工具** (`svs-test`) — 独立可执行文件，输出彩色报告，适合手动验证
- **全链路 E2E** — 链式执行 ExportCert → ValidateCert → SignData → VerifySignedData → EnvelopeEnc → EnvelopeDec
- **本地 SM2 验签** — 无需连接服务器，纯本地 SM2 签名验证
- **诊断模式** — 穷举参数组合，定位验签失败根因

## 支持的接口

| 分类 | 接口 |
|------|------|
| 证书管理 | ExportCert / ValidateCert / ParseCert |
| 摘要运算 | Digest (SM3) |
| 数字签名 | SignData (P1) / SignMessage (CMS) |
| 签名验证 | VerifySignedData / VerifySignedMessage |
| 数字信封 | envelopeEnc / envelopeDec |
| 多包签名 | SignDataInit/Update/Final, SignMessageInit/Update/Final |
| 多包验签 | VerifySignedDataInit/Update/Final, VerifySignedMessageInit/Update/Final |

## 快速开始

### 下载预编译程序

前往 [GitHub Releases](https://github.com/ccasa-project/svs-test/releases) 下载 `svs-test` CLI 工具。

### 源码编译

```bash
# 环境要求：Go 1.21+
git clone https://github.com/ccasa-project/svs-test.git
cd svs-test

# 编译 CLI 工具
go build -o svs-test ./cmd/
```

### 配置

```bash
cp .env.example .env
vi .env   # 填入 SVS 服务器地址和测试参数
```

| 环境变量 | 说明 | 必填 |
|----------|------|------|
| `SVS_BASE_URL` | 服务器地址，默认 `http://YOUR_SVS_HOST` | 是 |
| `SVS_KEY_INDEX` | 密钥索引，默认 `1` | 是 |
| `SVS_KEY_VALUE` | 密钥访问码（PIN） | 签名/验签测试必填 |
| `SVS_TEST_IDENTIFICATION` | 证书唯一标识 base64 | E2E 及证书接口必填 |
| `SVS_TEST_CERT_ID` | 加密证书标识 base64 | 数字信封测试必填 |

> 优先级：CLI flag > 系统环境变量 > `.env` 文件

### 运行

```bash
# CLI 全量测试
./svs-test

# 分组测试
./svs-test --run cert       # 证书接口
./svs-test --run digest     # 摘要接口
./svs-test --run sign       # 签名接口
./svs-test --run verify     # 验签接口
./svs-test --run envelope   # 数字信封
./svs-test --run diagnose   # 诊断验签

# Go 测试
go test ./...
go test -run TestApiE2ECorrectness -v
```

### 本地 SM2 验签

无需连接服务器，纯本地执行：

```bash
# 原文模式
./svs-test --run local-verify \
  --pubkey MFkwEwYH... \
  --msg aGVsbG8= \
  --signature MEUCIQD...

# E 值模式（跳过 Z+SM3）
./svs-test --run local-verify \
  --pubkey MFkwEwYH... \
  --e-value jwoLlw2x... \
  --signature TXew0Bkl...
```

## 配套项目

| 项目 | 说明 |
|------|------|
| [0029-svs-mock](https://github.com/ccasa-project/0029-svs-mock) | SVS 后端服务模拟（Rust，JSON HTTP API） |
| [0016-skf-mock](https://github.com/ccasa-project/0016-skf-mock) | GM/T 0016 智能密码钥匙模拟（Rust 动态库） |
| [0018-sdf-mock](https://github.com/ccasa-project/0018-sdf-mock) | GM/T 0018 服务器密码机模拟（Rust 动态库） |

## 文档

完整文档：https://ccasa-project.github.io/svs-test/

## 依赖

| 包 | 用途 |
|----|------|
| [go-resty/resty](https://github.com/go-resty/resty) | HTTP 客户端 |
| [joho/godotenv](https://github.com/joho/godotenv) | 加载 `.env` 配置 |
| [stretchr/testify](https://github.com/stretchr/testify) | 测试断言 |
| [tjfoc/gmsm](https://github.com/tjfoc/gmsm) | 国密 SM2/SM3 算法 |

## License

[MIT](LICENSE)
