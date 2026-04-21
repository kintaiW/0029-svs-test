# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概述

本项目是 **GM/T 0029-2014 签名验签服务器（SVS）** 的接口测试套件，用 Go 编写。
配套后端服务：[0029-svs-mock](https://github.com/ccasa-project/0029-svs-mock)。

包含两种运行方式：

1. **Go 测试（`go test`）** — 标准测试框架，适合 CI/集成测试
2. **CLI 工具（`cmd/main.go`）** — 独立可执行文件，输出彩色报告，适合手动验证

## 常用命令

### 运行测试

```bash
go test ./...
go test -run TestApiE2ECorrectness -v
SVS_ENV_FILE=/path/to/custom.env go test ./...
```

### 构建 CLI 工具

```bash
go build -o svs-test ./cmd/
./svs-test
./svs-test --run cert
./svs-test --run digest
./svs-test --run sign
./svs-test --run envelope
./svs-test --env-file /path/to/.env --base-url http://<your-svs-ip>
```

## 配置

复制 `.env.example` 为 `.env` 并填入真实值。

关键环境变量：

| 变量 | 说明 | 必填 |
|------|------|------|
| `SVS_BASE_URL` | 服务器地址（默认 `http://YOUR_SVS_HOST`） | 是 |
| `SVS_KEY_INDEX` | 密钥索引（默认 `1`） | 是 |
| `SVS_KEY_VALUE` | 密钥访问码（PIN） | 签名/验签测试必填 |
| `SVS_TEST_IDENTIFICATION` | 证书唯一标识 base64 | E2E 及证书接口必填 |
| `SVS_TEST_CERT_ID` | 加密证书标识 base64 | 数字信封测试必填 |

> 优先级：CLI flag > 系统环境变量 > `.env` 文件

## 架构

```
├── main_test.go       # TestMain 钩子：测试前加载 .env
├── svs_api_test.go    # 各接口单元测试（helpers + 每个 API 一个 Test 函数）
├── e2e_test.go        # 全链路正确性测试，链式传递中间数据
└── cmd/main.go        # CLI 工具，复用相同测试逻辑，输出彩色报告
```

### 测试数据流

E2E 测试和 CLI 的 `runAll` 均采用链式执行：
`ExportCert` → `ValidateCert` / `ParseCert` → `SignData` / `SignMessage` → `VerifySignedData` / `VerifySignedMessage` → `EnvelopeEnc` → `EnvelopeDec`

### HTTP 协议约定

- 请求体格式：`application/x-www-form-urlencoded`
- 自定义请求头：`SVS-Request-Version: v1`、`SVS-Request-Time: <yyyyMMddHHmmss+0800>`
- 响应体格式：`application/x-www-form-urlencoded`，`respValue=0` 表示成功
- Base64 字符串在 form 参数中需做 URL 编码（`+` → `%2B`，`/` → `%2F`，`=` → `%3D`）

### 跳过逻辑

缺少必要环境变量时，相关测试自动 `t.Skip()`（`go test`）或标记为 `⊘ SKIP`（CLI），不报错。
