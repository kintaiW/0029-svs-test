# svs-test 开源项目整理计划

## 背景

将 svsc 目录整理为 `ccasa-project/svs-test` 开源项目，作为 `ccasa-project/0029-svs-mock` 的配套测试工具。

## 待办

### 一、目录结构扁平化
- [x] 将 `svsc_test/*` 全部内容上提到项目根目录
- [x] 删除厂商文档（3个纽创信安 .docx/.pdf + GM/T 0029 PDF）
- [x] 删除预编译二进制 `svsc-test`（10MB）
- [x] 删除 `.env`（含真实凭据）
- [x] 删除旧的 `.claude/` 目录

### 二、项目重命名（svsc_test → svs-test）
- [x] `go.mod`: module 路径改为 `github.com/ccasa-project/svs-test`
- [x] 3 个测试文件: `package svsc_test` → `package svs_test`
- [x] 文件重命名: `svsc_api_test.go` → `svs_api_test.go`
- [x] `cmd/main.go`: 注释/文档中的引用泛化
- [x] `main_test.go`: 日志中 `[svsc_test]` → `[svs-test]`
- [x] `.env.example`: 标题注释泛化

### 三、基础文件
- [x] 创建 `.gitignore`（svs-test 二进制、.env）
- [x] 创建 `LICENSE`（MIT）
- [x] 重写 `README.md` — 泛化为 GM/T 0029 SVS 测试套件
- [x] 更新 `CLAUDE.md`

### 四、GitHub Pages（docs/）
- [x] `docs/_config.yml`
- [x] `docs/assets/style.css`（复用 SDF 的 CSS）
- [x] `docs/index.html` — 落地页
- [x] `docs/guide.html` — 快速开始
- [x] `docs/api.html` — CLI 命令参考
- [x] `docs/config.html` — 配置说明

### 五、GitHub Actions Release
- [x] `.github/workflows/release.yml` — 编译 Go CLI，打包到 Release

## 最终目录结构

```
svs-test/
├── .github/workflows/release.yml
├── .gitignore
├── LICENSE
├── README.md
├── CLAUDE.md
├── go.mod / go.sum
├── .env.example
├── main_test.go
├── svs_api_test.go
├── e2e_test.go
├── cmd/main.go
└── docs/
    ├── _config.yml
    ├── assets/style.css
    ├── index.html
    ├── guide.html
    ├── api.html
    └── config.html
```

## Review

### 完成的改动

1. **目录扁平化**：`svsc_test/*` 全部上提到根目录，删除了 4 个厂商文档（纽创信安协议 + GM/T 0029 PDF）、预编译二进制（10MB）、`.env`（含真实凭据）、`.claude/` 目录

2. **项目重命名**：
   - Module: `svsc_test` → `github.com/ccasa-project/svs-test`
   - Package: `svsc_test` → `svs_test`（3 个文件）
   - 文件: `svsc_api_test.go` → `svs_api_test.go`
   - 注释/日志中 "纽创信安 XC-M30W" 泛化为 "GM/T 0029-2014 SVS"
   - `go build` 和 `go vet` 均通过

3. **基础文件**：`.gitignore`、`LICENSE`（MIT）、`README.md`（含配套项目链接）、`CLAUDE.md`

4. **GitHub Pages**（6 文件）：落地页（特性卡片/E2E 流程图/代码示例/接口矩阵/配套项目）、快速开始、CLI 命令参考、配置说明

5. **Release 工作流**：Go 1.21 编译，打包 svs-test + .env.example + README.md

### 注意事项

- svs-mock 使用 JSON API，而本测试套件使用 form-urlencoded 协议（兼容真实设备）。已在 guide.html 中标注协议差异。
