// cmd/main.go
// GM/T 0029-2014 签名验签服务器（SVS）接口 CLI 测试工具。
// 支持从 .env 配置文件或 flag 参数加载配置，输出彩色测试报告。
//
// 构建:
//
//	go build -o svs-test ./cmd/
//
// 用法:
//
//	./svs-test [--env-file .env] [--run all|cert|digest|sign|verify|envelope|e2e]
package main

import (
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"math/big"

	"github.com/go-resty/resty/v2"
	"github.com/joho/godotenv"
	"github.com/tjfoc/gmsm/sm2"
)

// ─────────────────────────────────────────────
// ANSI 颜色常量
// ─────────────────────────────────────────────

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
)

// ─────────────────────────────────────────────
// 配置
// ─────────────────────────────────────────────

// Config 存储所有运行时配置，来源优先级：CLI flag > 环境变量 > .env 文件
type Config struct {
	BaseURL        string
	KeyIndex       string
	KeyValue       string
	Identification string // 用于 ExportCert，证书唯一标识 base64
	CertID         string // 用于数字信封，加密证书标识 base64
	Cert           string // 用于 cert-info，证书 base64（--cert flag 或 SVS_TEST_CERT）
	Msg            string // 用于 local-verify，待验签原文的 base64（--msg flag）
	PubKey         string // 用于 local-verify，SPKI 公钥 base64（--pubkey flag，与 --cert 互斥）
	EValue         string // 用于 local-verify，预计算 E 值 base64（--e-value flag，与 --msg 互斥）
	Signature      string // 用于 local-verify，签名值 base64（--signature flag）
	Verbose        bool
	ShowCurl       bool // 输出每个请求等价的 curl 命令
	Timeout        time.Duration
}

// loadConfig 按优先级加载配置：先读 .env 文件，再叠加系统环境变量（不覆盖已有值）
func loadConfig(envFile string) *Config {
	if err := godotenv.Load(envFile); err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("%s[INFO] 未找到配置文件 %q，使用系统环境变量%s\n", colorYellow, envFile, colorReset)
		} else {
			fmt.Fprintf(os.Stderr, "%s[WARN] 配置文件加载失败: %v%s\n", colorYellow, err, colorReset)
		}
	}
	return &Config{
		BaseURL:        getEnv("SVS_BASE_URL", "http://YOUR_SVS_HOST"),
		KeyIndex:       getEnv("SVS_KEY_INDEX", "1"),
		KeyValue:       os.Getenv("SVS_KEY_VALUE"),
		Identification: os.Getenv("SVS_TEST_IDENTIFICATION"),
		CertID:         os.Getenv("SVS_TEST_CERT_ID"),
		Cert:           os.Getenv("SVS_TEST_CERT"),
		Timeout:        30 * time.Second,
	}
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

// ─────────────────────────────────────────────
// HTTP 客户端
// ─────────────────────────────────────────────

func newHTTPClient(cfg *Config) *resty.Client {
	return resty.New().
		SetBaseURL(strings.TrimRight(cfg.BaseURL, "/")).
		SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true}). // 禁用证书验证（仅测试）
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetHeader("SVS-Request-Version", "v1").
		SetHeader("SVS-Request-Time", time.Now().Format("20060102150405")+"+0800").
		SetTimeout(cfg.Timeout)
}

// ─────────────────────────────────────────────
// 工具函数
// ─────────────────────────────────────────────

// b64Enc 对字节做 base64 编码
func b64Enc(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// urlEncB64 对 base64 字符串中的特殊字符做 URL 编码（+/=）
func urlEncB64(s string) string {
	s = strings.ReplaceAll(s, "+", "%2B")
	s = strings.ReplaceAll(s, "/", "%2F")
	s = strings.ReplaceAll(s, "=", "%3D")
	return s
}

// getRespValue 从 form-urlencoded 响应体解析 respValue 整数
func getRespValue(body string) int {
	var n int
	fmt.Sscanf(getField(body, "respValue"), "%d", &n)
	return n
}

// getField 从 form-urlencoded 响应体获取指定字段。
// Reason: 不使用 url.ParseQuery，因其将 + 解码为空格；
// 服务器返回的 base64 值中 + 是合法字符，应保留原样。
func getField(body, field string) string {
	for _, pair := range strings.Split(body, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k != field {
			continue
		}
		// 用 PathUnescape 只解码 %xx，不将 + 转为空格
		decoded, err := url.PathUnescape(v)
		if err != nil {
			return v
		}
		return decoded
	}
	return ""
}

// sampleInData 返回统一的测试原文及其 base64 编码（resty 会自动 URL 编码）
func sampleInData() (raw []byte, b64 string) {
	raw = []byte("svsc-cli correctness test 12345")
	b64 = b64Enc(raw)
	return
}

// urlDecB64 将 printCurl 打印时使用的已编码值还原为原始字符串，
// 逆转 urlEncB64 的 %2B/%2F/%3D 替换，使 curl --data-urlencode 能正确重新编码。
func urlDecB64(s string) string {
	s = strings.ReplaceAll(s, "%2B", "+")
	s = strings.ReplaceAll(s, "%2F", "/")
	s = strings.ReplaceAll(s, "%3D", "=")
	return s
}

// printCurl 在 cfg.ShowCurl 为 true 时，打印等价的 curl 命令。
// 使用 --data-urlencode 'key=rawValue' 格式，避免手动编码与 curl 编码冲突。
func printCurl(cfg *Config, endpoint string, formData map[string]string) {
	if !cfg.ShowCurl {
		return
	}
	// 对 key 排序，保证输出顺序稳定
	keys := make([]string, 0, len(formData))
	for k := range formData {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	reqTime := time.Now().Format("20060102150405") + "+0800"
	fullURL := strings.TrimRight(cfg.BaseURL, "/") + endpoint

	fmt.Printf("%s%s# curl equivalent:%s\n", colorBold, colorYellow, colorReset)
	fmt.Printf("curl -sk -X POST '%s' \\\n", fullURL)
	fmt.Printf("  -H 'Content-Type: application/x-www-form-urlencoded' \\\n")
	fmt.Printf("  -H 'SVS-Request-Version: v1' \\\n")
	fmt.Printf("  -H 'SVS-Request-Time: %s'", reqTime)
	for _, k := range keys {
		fmt.Printf(" \\\n  --data-urlencode '%s=%s'", k, formData[k])
	}
	fmt.Printf("\n\n")
}

// ─────────────────────────────────────────────
// 测试结果
// ─────────────────────────────────────────────

// Result 单个接口的测试结果
type Result struct {
	Name     string
	Pass     bool
	Skip     bool
	SkipMsg  string
	ErrMsg   string
	Duration time.Duration
}

func resultPass(name string, d time.Duration) Result {
	return Result{Name: name, Pass: true, Duration: d}
}
func resultFail(name string, d time.Duration, msg string) Result {
	return Result{Name: name, ErrMsg: msg, Duration: d}
}
func resultSkip(name, reason string) Result {
	return Result{Name: name, Skip: true, SkipMsg: reason}
}

// printResult 以彩色格式打印单条结果
func printResult(r Result) {
	switch {
	case r.Skip:
		fmt.Printf("  %s⊘ %-38s SKIP: %s%s\n", colorYellow, r.Name, r.SkipMsg, colorReset)
	case r.Pass:
		fmt.Printf("  %s✓ %-38s %v%s\n", colorGreen, r.Name, r.Duration.Round(time.Millisecond), colorReset)
	default:
		fmt.Printf("  %s✗ %-38s FAIL: %s%s\n", colorRed, r.Name, r.ErrMsg, colorReset)
	}
}

// Summary 汇总统计
type Summary struct {
	Pass  int
	Fail  int
	Skip  int
	Total time.Duration
}

func (s *Summary) add(r Result) {
	switch {
	case r.Skip:
		s.Skip++
	case r.Pass:
		s.Pass++
	default:
		s.Fail++
	}
}

// ─────────────────────────────────────────────
// 各接口测试函数
// ─────────────────────────────────────────────

// testExportCert 测试 /ExportCert，返回导出的证书 base64
func testExportCert(c *resty.Client, cfg *Config, identification string) (Result, string) {
	if identification == "" {
		return resultSkip("ExportCert", "SVS_TEST_IDENTIFICATION 未设置"), ""
	}
	// Reason: identification 来自配置，本身已是 base64，resty 会自动做 URL 编码
	fd := map[string]string{"identification": identification}
	printCurl(cfg, "/ExportCert", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/ExportCert")
	d := time.Since(start)
	if err != nil {
		return resultFail("ExportCert", d, err.Error()), ""
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("ExportCert", d, fmt.Sprintf("respValue=%d", rv)), ""
	}
	cert := getField(body, "cert")
	if cert == "" {
		return resultFail("ExportCert", d, "cert 字段为空"), ""
	}
	return resultPass("ExportCert", d), cert
}

// testValidateCert 测试 /ValidateCert（CRL 模式）
func testValidateCert(c *resty.Client, cfg *Config, cert string) Result {
	if cert == "" {
		return resultSkip("ValidateCert", "无可用证书")
	}
	fd := map[string]string{"ocsp": "FALSE", "cert": cert}
	printCurl(cfg, "/ValidateCert", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/ValidateCert")
	d := time.Since(start)
	if err != nil {
		return resultFail("ValidateCert", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("ValidateCert", d, fmt.Sprintf("respValue=%d", rv))
	}
	var state int
	fmt.Sscanf(getField(body, "state"), "%d", &state)
	if state != 0 {
		return resultFail("ValidateCert", d, fmt.Sprintf("证书状态异常 state=%d", state))
	}
	return resultPass("ValidateCert", d)
}

// testParseCert 测试 /ParseCert（解析 Subject）
func testParseCert(c *resty.Client, cfg *Config, cert string) Result {
	if cert == "" {
		return resultSkip("ParseCert", "无可用证书")
	}
	const SGD_CERT_SUBJECT = 0x00000007
	fd := map[string]string{
		"infoType": fmt.Sprintf("%d", SGD_CERT_SUBJECT),
		"cert":     cert,
	}
	printCurl(cfg, "/ParseCert", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/ParseCert")
	d := time.Since(start)
	if err != nil {
		return resultFail("ParseCert", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("ParseCert", d, fmt.Sprintf("respValue=%d", rv))
	}
	return resultPass("ParseCert", d)
}

// testDigest 测试 /Digest（SM3 摘要）
func testDigest(c *resty.Client, cfg *Config) Result {
	_, inData := sampleInData()
	fd := map[string]string{"algId": "1", "inData": inData}
	printCurl(cfg, "/Digest", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/Digest")
	d := time.Since(start)
	if err != nil {
		return resultFail("Digest (SM3)", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("Digest (SM3)", d, fmt.Sprintf("respValue=%d", rv))
	}
	return resultPass("Digest (SM3)", d)
}

// testSignData 测试 /SignData（P1 签名），返回签名值 base64
func testSignData(c *resty.Client, cfg *Config) (Result, string) {
	if cfg.KeyValue == "" {
		return resultSkip("SignData (P1)", "SVS_KEY_VALUE 未设置"), ""
	}
	const SGD_SM3_SM2 = 0x00020201
	raw, inData := sampleInData()
	fd := map[string]string{
		"signMethod": fmt.Sprintf("%d", SGD_SM3_SM2),
		"keyIndex":   cfg.KeyIndex,
		"keyValue":   cfg.KeyValue,
		"inDataLen":  fmt.Sprintf("%d", len(raw)),
		"inData":     inData,
	}
	printCurl(cfg, "/SignData", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/SignData")
	d := time.Since(start)
	if err != nil {
		return resultFail("SignData (P1)", d, err.Error()), ""
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("SignData (P1)", d, fmt.Sprintf("respValue=%d", rv)), ""
	}
	sig := getField(body, "signature")
	if sig == "" {
		return resultFail("SignData (P1)", d, "signature 为空"), ""
	}
	return resultPass("SignData (P1)", d), sig
}

// testVerifySignedData 测试 /VerifySignedData（P1 验签）
func testVerifySignedData(c *resty.Client, cfg *Config, cert, signature string) Result {
	if cert == "" || signature == "" {
		return resultSkip("VerifySignedData (P1)", "缺少证书或签名值")
	}
	raw, inData := sampleInData()
	fd := map[string]string{
		"type":        "1",
		"cert":        cert,
		"signature":   signature,
		"inDataLen":   fmt.Sprintf("%d", len(raw)),
		"inData":      inData,
		"verifyLevel": "1",
	}
	printCurl(cfg, "/VerifySignedData", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/VerifySignedData")
	d := time.Since(start)
	if err != nil {
		return resultFail("VerifySignedData (P1)", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("VerifySignedData (P1)", d, fmt.Sprintf("respValue=%d", rv))
	}
	return resultPass("VerifySignedData (P1)", d)
}

// testSignMessage 测试 /SignMessage（PKCS7 签名），返回 signedMessage base64
func testSignMessage(c *resty.Client, cfg *Config) (Result, string) {
	if cfg.KeyValue == "" {
		return resultSkip("SignMessage (P7)", "SVS_KEY_VALUE 未设置"), ""
	}
	const SGD_SM3_SM2 = 0x00020201
	raw, inData := sampleInData()
	fd := map[string]string{
		"signMethod":               fmt.Sprintf("%d", SGD_SM3_SM2),
		"keyIndex":                 cfg.KeyIndex,
		"keyValue":                 cfg.KeyValue,
		"inDataLen":                fmt.Sprintf("%d", len(raw)),
		"inData":                   inData,
		"hashFlag":                 "FALSE",
		"originalText":             "FALSE",
		"certificateChain":         "FALSE",
		"crl":                      "FALSE",
		"authenticationAttributes": "FALSE",
	}
	printCurl(cfg, "/SignMessage", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/SignMessage")
	d := time.Since(start)
	if err != nil {
		return resultFail("SignMessage (P7)", d, err.Error()), ""
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("SignMessage (P7)", d, fmt.Sprintf("respValue=%d", rv)), ""
	}
	sm := getField(body, "signedMessage")
	if sm == "" {
		return resultFail("SignMessage (P7)", d, "signedMessage 为空"), ""
	}
	return resultPass("SignMessage (P7)", d), sm
}

// testVerifySignedMessage 测试 /VerifySignedMessage（PKCS7 验签）
func testVerifySignedMessage(c *resty.Client, cfg *Config, signedMessage string) Result {
	if signedMessage == "" {
		return resultSkip("VerifySignedMessage (P7)", "缺少 PKCS7 签名值")
	}
	raw, inData := sampleInData()
	fd := map[string]string{
		"inDataLen":                fmt.Sprintf("%d", len(raw)),
		"inData":                   inData,
		"signedMessage":            signedMessage,
		"hashFlag":                 "FALSE",
		"originalText":             "FALSE",
		"certificateChain":         "FALSE",
		"crl":                      "FALSE",
		"authenticationAttributes": "FALSE",
	}
	printCurl(cfg, "/VerifySignedMessage", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/VerifySignedMessage")
	d := time.Since(start)
	if err != nil {
		return resultFail("VerifySignedMessage (P7)", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("VerifySignedMessage (P7)", d, fmt.Sprintf("respValue=%d", rv))
	}
	return resultPass("VerifySignedMessage (P7)", d)
}

// testEnvelopeEnc 测试 /envelopeEnc（数字信封加密），返回密文 base64
func testEnvelopeEnc(c *resty.Client, cfg *Config, certID string) (Result, string) {
	if certID == "" {
		return resultSkip("EnvelopeEnc", "SVS_TEST_CERT_ID 未设置"), ""
	}
	_, inData := sampleInData()
	fd := map[string]string{"certID": certID, "data": inData}
	printCurl(cfg, "/envelopeEnc", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/envelopeEnc")
	d := time.Since(start)
	if err != nil {
		return resultFail("EnvelopeEnc", d, err.Error()), ""
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("EnvelopeEnc", d, fmt.Sprintf("respValue=%d", rv)), ""
	}
	ed := getField(body, "envelopedData")
	if ed == "" {
		return resultFail("EnvelopeEnc", d, "envelopedData 为空"), ""
	}
	return resultPass("EnvelopeEnc", d), ed
}

// testEnvelopeDec 测试 /envelopeDec（数字信封解密）
func testEnvelopeDec(c *resty.Client, cfg *Config, certID, envelopedData string) Result {
	if certID == "" || envelopedData == "" {
		return resultSkip("EnvelopeDec", "缺少 certID 或密文")
	}
	fd := map[string]string{
		"certID":        certID,
		"envelopedData": envelopedData,
	}
	printCurl(cfg, "/envelopeDec", fd)
	start := time.Now()
	resp, err := c.R().
		SetFormData(fd).
		Post("/envelopeDec")
	d := time.Since(start)
	if err != nil {
		return resultFail("EnvelopeDec", d, err.Error())
	}
	body := resp.String()
	if rv := getRespValue(body); rv != 0 {
		return resultFail("EnvelopeDec", d, fmt.Sprintf("respValue=%d", rv))
	}
	return resultPass("EnvelopeDec", d)
}

// ─────────────────────────────────────────────
// 证书公钥提取（本地解析，无需调用服务器）
// ─────────────────────────────────────────────

// extractSM2PublicKey 从证书中提取公钥原始字节。
// 支持两种输入格式：
//   - 纯 DER 的 base64（标准格式）
//   - PEM 格式的 base64（即对 "-----BEGIN CERTIFICATE-----..." 再做一次 base64）
//
// 对于 SM2 证书，公钥格式为未压缩 EC 点：04 || X || Y（共 65 字节）。
// Reason: 手动解析 ASN.1，因 Go 标准库 x509 不支持 SM2 曲线（OID 1.2.156.10197.1.301）。
func extractSM2PublicKey(certB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return nil, fmt.Errorf("base64 解码失败: %w", err)
	}

	// 检测是否为 PEM 格式（-----BEGIN CERTIFICATE-----）
	// Reason: .env 中有时存放的是对 PEM 文本再做一次 base64 的值
	certDER := raw
	if strings.HasPrefix(string(raw), "-----BEGIN") {
		pemContent := strings.TrimSpace(string(raw))
		lines := strings.Split(pemContent, "\n")
		var body strings.Builder
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-----") {
				continue
			}
			body.WriteString(line)
		}
		certDER, err = base64.StdEncoding.DecodeString(body.String())
		if err != nil {
			return nil, fmt.Errorf("PEM body base64 解码失败: %w", err)
		}
	}

	// 解析最外层 Certificate SEQUENCE
	var cert asn1.RawValue
	if _, err = asn1.Unmarshal(certDER, &cert); err != nil {
		return nil, fmt.Errorf("解析 Certificate 失败: %w", err)
	}

	// 解析 TBSCertificate（Certificate 的第一个字段）
	var tbs asn1.RawValue
	if _, err = asn1.Unmarshal(cert.Bytes, &tbs); err != nil {
		return nil, fmt.Errorf("解析 TBSCertificate 失败: %w", err)
	}

	inner := tbs.Bytes

	// version [0] EXPLICIT（可选字段，context class tag 0）
	if len(inner) > 0 && inner[0] == 0xa0 {
		var v asn1.RawValue
		if inner, err = asn1.Unmarshal(inner, &v); err != nil {
			return nil, fmt.Errorf("解析 version 失败: %w", err)
		}
	}

	// 依次跳过：serialNumber, signature, issuer, validity, subject（共 5 个字段）
	for i := 0; i < 5; i++ {
		var v asn1.RawValue
		if inner, err = asn1.Unmarshal(inner, &v); err != nil {
			return nil, fmt.Errorf("跳过 TBS 字段 %d 失败: %w", i, err)
		}
	}

	// subjectPublicKeyInfo SEQUENCE
	var spki asn1.RawValue
	if _, err = asn1.Unmarshal(inner, &spki); err != nil {
		return nil, fmt.Errorf("解析 SubjectPublicKeyInfo 失败: %w", err)
	}

	// 跳过 AlgorithmIdentifier SEQUENCE
	spkiInner := spki.Bytes
	var algID asn1.RawValue
	if spkiInner, err = asn1.Unmarshal(spkiInner, &algID); err != nil {
		return nil, fmt.Errorf("解析 AlgorithmIdentifier 失败: %w", err)
	}

	// 解析 subjectPublicKey BIT STRING
	var pubKeyBits asn1.BitString
	if _, err = asn1.Unmarshal(spkiInner, &pubKeyBits); err != nil {
		return nil, fmt.Errorf("解析 subjectPublicKey BIT STRING 失败: %w", err)
	}

	return pubKeyBits.Bytes, nil
}

// testCertPubKey 从 cfg.Cert 提取 SM2 公钥并打印详细信息
func testCertPubKey(cfg *Config) []Result {
	if cfg.Cert == "" {
		return []Result{resultSkip("CertPubKey", "未指定证书（使用 --cert 或 SVS_TEST_CERT）")}
	}
	start := time.Now()
	pubKey, err := extractSM2PublicKey(cfg.Cert)
	d := time.Since(start)
	if err != nil {
		return []Result{resultFail("CertPubKey", d, err.Error())}
	}
	fmt.Printf("  公钥长度  : %d 字节\n", len(pubKey))
	fmt.Printf("  公钥(hex) : %s\n", hex.EncodeToString(pubKey))
	fmt.Printf("  公钥(b64) : %s\n", base64.StdEncoding.EncodeToString(pubKey))
	if len(pubKey) == 65 && pubKey[0] == 0x04 {
		fmt.Printf("  格式      : 未压缩 EC 点（04 || X[32] || Y[32]）\n")
		fmt.Printf("  X坐标(hex): %s\n", hex.EncodeToString(pubKey[1:33]))
		fmt.Printf("  Y坐标(hex): %s\n", hex.EncodeToString(pubKey[33:]))
	}
	return []Result{resultPass("CertPubKey", d)}
}

// ─────────────────────────────────────────────
// 本地 SM2 验签（无需服务器）
// ─────────────────────────────────────────────

// extractSM2PublicKeyFromSPKI 从 SubjectPublicKeyInfo（SPKI）DER base64 中提取 SM2 公钥原始字节。
// SPKI 格式：SEQUENCE { AlgorithmIdentifier, BIT STRING(04||X||Y) }。
// Reason: SPKI 是标准公钥交换格式（如 Java/OpenSSL 导出的公钥），比完整证书更轻量。
func extractSM2PublicKeyFromSPKI(spkiB64 string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(spkiB64)
	if err != nil {
		return nil, fmt.Errorf("base64 解码失败: %w", err)
	}

	var spki asn1.RawValue
	if _, err = asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("解析 SPKI SEQUENCE 失败: %w", err)
	}

	inner := spki.Bytes
	var algID asn1.RawValue
	if inner, err = asn1.Unmarshal(inner, &algID); err != nil {
		return nil, fmt.Errorf("解析 AlgorithmIdentifier 失败: %w", err)
	}

	var pubKeyBits asn1.BitString
	if _, err = asn1.Unmarshal(inner, &pubKeyBits); err != nil {
		return nil, fmt.Errorf("解析公钥 BIT STRING 失败: %w", err)
	}
	return pubKeyBits.Bytes, nil
}

// verifySM2WithPubKeyBytes 是本地验签的核心实现，接受原始公钥字节（04||X||Y）。
// Reason: 抽取公共逻辑，避免证书路径和 SPKI 路径重复验签代码。
// 同时支持 DER ASN.1 和原始 R‖S（64字节）两种签名��式。
func verifySM2WithPubKeyBytes(pubKeyBytes []byte, sigB64 string, msg []byte) (bool, error) {
	if len(pubKeyBytes) != 65 || pubKeyBytes[0] != 0x04 {
		return false, fmt.Errorf("公钥格式非法：期望 65 字节未压缩格式，实际 %d 字节", len(pubKeyBytes))
	}
	pub := &sm2.PublicKey{
		Curve: sm2.P256Sm2(),
		X:     new(big.Int).SetBytes(pubKeyBytes[1:33]),
		Y:     new(big.Int).SetBytes(pubKeyBytes[33:65]),
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false, fmt.Errorf("签名 base64 解码失败: %w", err)
	}
	r, s, err := parseSM2Signature(sigBytes)
	if err != nil {
		return false, err
	}
	// Reason: sm2.Sm2Verify 内部做 Z 值计算和 SM3 哈希，支持任意格式的 r/s 输入
	return sm2.Sm2Verify(pub, msg, nil, r, s), nil
}

// parseSM2Signature 解析签名字节，同时支持两种格式：
//   - DER ASN.1（首字节 0x30）：标准格式，服务器通常返回此格式
//   - 原始 R‖S（64字节，各 32 字节）：部分设备/SDK 返回此格式
// Reason: 不同实现可能返回不同格式，统一解析避免调用方手动判断。
func parseSM2Signature(sigBytes []byte) (r, s *big.Int, err error) {
	if len(sigBytes) > 0 && sigBytes[0] == 0x30 {
		var sig struct{ R, S *big.Int }
		if _, err = asn1.Unmarshal(sigBytes, &sig); err != nil {
			return nil, nil, fmt.Errorf("DER 签名解析失败: %w", err)
		}
		return sig.R, sig.S, nil
	}
	if len(sigBytes) == 64 {
		return new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:]), nil
	}
	return nil, nil, fmt.Errorf("签名格式无法识别（长度=%d，首字节=0x%02x）：支持 DER(0x30开头) 或 64字节原始R‖S", len(sigBytes), sigBytes[0])
}

// verifySM2WithEValueBytes 直接对 E 值（预计算哈希）执行 SM2 验签，跳过 Z 值计算和 SM3 哈希。
// Reason: 适用于调用方已在外部完成 SM3(Z||msg) 计算的场景，sm2.Verify 仅执行纯椭圆曲线验签数学。
func verifySM2WithEValueBytes(pubKeyBytes []byte, eValueB64, sigB64 string) (bool, error) {
	if len(pubKeyBytes) != 65 || pubKeyBytes[0] != 0x04 {
		return false, fmt.Errorf("公钥格式非法：期望 65 字节未压缩格式，实际 %d 字节", len(pubKeyBytes))
	}

	pub := &sm2.PublicKey{
		Curve: sm2.P256Sm2(),
		X:     new(big.Int).SetBytes(pubKeyBytes[1:33]),
		Y:     new(big.Int).SetBytes(pubKeyBytes[33:65]),
	}

	eValue, err := base64.StdEncoding.DecodeString(eValueB64)
	if err != nil {
		return false, fmt.Errorf("E 值 base64 解码失败: %w", err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false, fmt.Errorf("签名 base64 解码失败: %w", err)
	}

	r, s, err := parseSM2Signature(sigBytes)
	if err != nil {
		return false, err
	}

	// Reason: sm2.Verify 直接对 hash 执行 SM2 椭圆曲线验签，不做 Z 值或 SM3 计算
	return sm2.Verify(pub, eValue, r, s), nil
}

// verifySM2Locally 从证书中提取 SM2 公钥后在本地执行验签。
func verifySM2Locally(certB64, sigB64 string, msg []byte) (bool, error) {
	pubKeyBytes, err := extractSM2PublicKey(certB64)
	if err != nil {
		return false, fmt.Errorf("提取公钥失败: %w", err)
	}
	return verifySM2WithPubKeyBytes(pubKeyBytes, sigB64, msg)
}

// verifySM2LocallyWithSPKI 从 SPKI 公钥（SubjectPublicKeyInfo DER base64）直接执行本地验签。
// Reason: 提供无证书场景下的本地验签，只需对方公钥即可验证 SM2 签名。
func verifySM2LocallyWithSPKI(spkiB64, sigB64 string, msg []byte) (bool, error) {
	pubKeyBytes, err := extractSM2PublicKeyFromSPKI(spkiB64)
	if err != nil {
		return false, fmt.Errorf("解析 SPKI 公钥失败: %w", err)
	}
	return verifySM2WithPubKeyBytes(pubKeyBytes, sigB64, msg)
}

// testLocalVerify 执行本地 SM2 验签，返回测试结果。
// 公钥来源优先级：--pubkey（SPKI）> --cert（证书）。
// 输入模式：--e-value（E 值直���验签，跳过 Z+SM3）或 --msg（原文，内部做 Z+SM3）。
func testLocalVerify(cfg *Config) []Result {
	hasPubKey := cfg.PubKey != "" || cfg.Cert != ""
	hasInput := cfg.EValue != "" || cfg.Msg != ""
	if cfg.Signature == "" || !hasPubKey || !hasInput {
		return []Result{resultSkip("LocalSM2Verify", "需要 --signature，以及 --pubkey 或 --cert，以及 --e-value 或 --msg")}
	}

	// 提取原始公钥字节，供两种验签路径共用
	var pubKeyBytes []byte
	var err error
	if cfg.PubKey != "" {
		pubKeyBytes, err = extractSM2PublicKeyFromSPKI(cfg.PubKey)
	} else {
		pubKeyBytes, err = extractSM2PublicKey(cfg.Cert)
	}
	if err != nil {
		return []Result{resultFail("LocalSM2Verify", 0, "公钥解析失败: "+err.Error())}
	}

	start := time.Now()
	var ok bool

	if cfg.EValue != "" {
		// E 值模式：直接对预计算哈希验签，跳过 Z+SM3
		// Reason: 适用于签名方已在外部计算好 SM3(Z||msg) 的场景
		ok, err = verifySM2WithEValueBytes(pubKeyBytes, cfg.EValue, cfg.Signature)
	} else {
		// 原文模式：内部做 Z+SM3 后验签
		var msg []byte
		msg, err = base64.StdEncoding.DecodeString(cfg.Msg)
		if err != nil {
			return []Result{resultFail("LocalSM2Verify", 0, "原文 base64 解码失败: "+err.Error())}
		}
		ok, err = verifySM2WithPubKeyBytes(pubKeyBytes, cfg.Signature, msg)
	}

	d := time.Since(start)
	if err != nil {
		return []Result{resultFail("LocalSM2Verify", d, err.Error())}
	}
	if !ok {
		return []Result{resultFail("LocalSM2Verify", d, "验签失败（签名或原文不匹配）")}
	}
	return []Result{resultPass("LocalSM2Verify", d)}
}

// runLocalVerify 运行本地 SM2 验签分组
func runLocalVerify(cfg *Config) Summary {
	s := Summary{}
	start := time.Now()
	runGroup("本地 SM2 验签", &s, func() []Result { return testLocalVerify(cfg) })
	s.Total = time.Since(start)
	return s
}

// runCertInfo 运行证书公钥提取分组
func runCertInfo(cfg *Config) Summary {
	s := Summary{}
	start := time.Now()
	runGroup("证书公钥提取", &s, func() []Result { return testCertPubKey(cfg) })
	s.Total = time.Since(start)
	return s
}

// ─────────────────────────────────────────────
// 诊断验签 /VerifySignedData（穷举参数组合）
// ─────────────────────────────────────────────

// testDiagnoseVerify 用固定的证书/消息/签名数据，穷举 /VerifySignedData 的关键
// 参数组合，打印每种组合的 respValue，帮助定位验签失败的根本原因。
func testDiagnoseVerify(c *resty.Client, cfg *Config) []Result {
	// 固定测试数据（来自待排查的真实签名数据）
	const (
		cert   = "MIIESjCCA+6gAwIBAgIKEMWVfs4wm7Nt+DAMBggqgRzPVQGDdQUAMGcxCzAJBgNVBAYTAkNOMSUwIwYDVQQKDBxUcnVzdEFzaWEgVGVjaG5vbG9naWVzLCBJbmMuMQ0wCwYDVQQLDARHTUNBMSIwIAYDVQQDDBlUcnVzdEFzaWEgU00yIElkZW50aXR5IENBMB4XDTI2MDEyNzA2MDAwMFoXDTI3MDEyNzA1NTk1OVowXzFJMEcGA1UEBRNAZWJkZWQ4MWM1NGUyMDA4MzRmZjRhYjgwYjVlN2MxOTZlZWEzOGY5YzM2Y2RjNjc2YmEzNWE2ODdlMjNlMTMwNTESMBAGA1UEAwwJ6IuP5Zu95a6dMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEmJzoYsBrK8XvlH73Ft4EsVY1T6SDgRS/XrnwL/9Aidbg5HDwkenAVzZ/IQiFJNk1X1bVcUg1MXY3L+QWnSxw3KOCAoYwggKCMIGTBggrBgEFBQcBAQSBhjCBgzBBBggrBgEFBQcwAoY1aHR0cDovL2ljYS5nbS50cnVzdGFzaWEuY24vVHJ1c3RBc2lhU00ySWRlbnRpdHlDQS5jZXIwPgYIKwYBBQUHMAGGMmh0dHA6Ly9vY3NwLmdtLnRydXN0YXNpYS5jbi9UcnVzdEFzaWFTTTJJZGVudGl0eUNBMB8GA1UdIwQYMBaAFNUsJHlc2VhYcW4lbEGvl7Hi4HYfMAkGA1UdEwQCMAAwRQYDVR0gBD4wPDA6BggqgRyHhBgCBDAuMCwGCCsGAQUFBwIBFiBodHRwczovL3d3dy50cnVzdGFzaWEuY29tL2Nwcy1jbjCCAScGA1UdHwSCAR4wggEaMG+gbaBrpGkwZzELMAkGA1UEBhMCQ04xJTAjBgNVBAoMHFRydXN0QXNpYSBUZWNobm9sb2dpZXMsIEluYy4xDTALBgNVBAsMBEdNQ0ExIjAgBgNVBAMMGVRydXN0QXNpYSBTTTIgSWRlbnRpdHkgQ0EwO6A5oDeGNWh0dHA6Ly9jcmwuZ20udHJ1c3Rhc2lhLmNuL1RydXN0QXNpYVNNMklkZW50aXR5Q0EuY3JsMGqgaKBmhmRsZGFwOi8vY3JsLmdtLnRydXN0YXNpYS5jbi9DTj1UcnVzdEFzaWEgU00yIElkZW50aXR5IENBLE9VPUdNQ0EsTz1UcnVzdEFzaWEgVGVjaG5vbG9naWVzXCwgSW5jLixDPUNOMA4GA1UdDwEB/wQEAwIGwDAdBgNVHQ4EFgQUZkTtAU1G2jR+77F2Ou8RN8T6DNQwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMAwGCCqBHM9VAYN1BQADSAAwRQIhAIZzsez7qo/O9edO7XJm6Nml7F+bVt/iLnq0Id3LcKLxAiAo15I2Z9ZpjQPOh2UQ9uovxWxg2NCHWuyhq1lt9YRYIg=="
		msgB64 = "vlTXUWgVn1yGaCjacEpws3mhxX/uhRFu9ilCDT6Bl2HSYOt2dWTv88kq1O3bJyIdMyxzlCQUbWixQh3sOIi0oXwVGaKnl6++SHlkYOYqW1ncFmwEgFDKKas/2I0I55iCneYXdl2Udi5OerhBKxpf2DhZkbR894qs2aguSOT8c4g="
		sigB64 = "MEUCIQD9T0jds0zpToDZlxxMoDOQJHYTfhtf9BGPjMEV5IbJ1AIgAOtQtHsk5A02MufT0zXcowjC2IdMkmsYtaS9IYbKBGs="
	)

	// 解码消息，获取原始字节长度（inDataLen 的正确值应是原始字节数）
	msgRaw, err := base64.StdEncoding.DecodeString(msgB64)
	if err != nil {
		return []Result{resultFail("Diagnose/decode", 0, "消息 base64 解码失败: "+err.Error())}
	}
	rawLen := len(msgRaw) // 原始字节数（正确的 inDataLen）
	b64Len := len(msgB64) // base64 字符串长度（常见误用值）

	// 穷举关键参数组合
	// Reason: inDataLen 和 verifyLevel 是验签失败的两大常见疑点
	cases := []struct {
		label     string
		inDataLen int
		verifyLvl int
	}{
		{fmt.Sprintf("len=原始字节(%d),level=1", rawLen), rawLen, 1},
		{fmt.Sprintf("len=b64长度(%d),level=1", b64Len), b64Len, 1},
		{"len=原始字节,level=0", rawLen, 0},
		{"len=原始字节,level=2", rawLen, 2},
		{"len=0,level=1", 0, 1},
	}

	results := make([]Result, 0, len(cases))
	for _, tc := range cases {
		fd := map[string]string{
			"type":        "1",
			"cert":        cert,
			"signature":   sigB64,
			"inDataLen":   fmt.Sprintf("%d", tc.inDataLen),
			"inData":      msgB64,
			"verifyLevel": fmt.Sprintf("%d", tc.verifyLvl),
		}
		printCurl(cfg, "/VerifySignedData", fd)
		start := time.Now()
		resp, err := c.R().SetFormData(fd).Post("/VerifySignedData")
		d := time.Since(start)
		name := "Diagnose/" + tc.label
		if err != nil {
			results = append(results, resultFail(name, d, err.Error()))
			continue
		}
		rv := getRespValue(resp.String())
		// Reason: 诊断模式展示所有结果，0 为成功（找到正确参数组合），非 0 说明该组合无效
		if rv == 0 {
			results = append(results, resultPass(name, d))
		} else {
			results = append(results, resultFail(name, d, fmt.Sprintf("respValue=%d", rv)))
		}
	}
	return results
}

// runDiagnose 仅运行诊断验签分组
func runDiagnose(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("诊断验签 (穷举参数组合)", &s, func() []Result {
		return testDiagnoseVerify(c, cfg)
	})
	s.Total = time.Since(start)
	return s
}

// ─────────────────────────────────────────────
// 分组运行器
// ─────────────────────────────────────────────

// runGroup 运行一个接口分组，打印标题并汇总结果
func runGroup(title string, s *Summary, fn func() []Result) {
	fmt.Printf("\n%s%s[%s]%s\n", colorBold, colorCyan, title, colorReset)
	for _, r := range fn() {
		printResult(r)
		s.add(r)
	}
}

// runAll 按顺序运行所有接口，链式传递中间结果
func runAll(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()

	// 共享状态：各组间传递中间数据
	var cert, p1Sig, p7Sig, envData string

	runGroup("证书接口", &s, func() []Result {
		r1, co := testExportCert(c, cfg, cfg.Identification)
		cert = co
		r2 := testValidateCert(c, cfg, cert)
		r3 := testParseCert(c, cfg, cert)
		return []Result{r1, r2, r3}
	})

	runGroup("摘要接口", &s, func() []Result {
		return []Result{testDigest(c, cfg)}
	})

	runGroup("签名接口", &s, func() []Result {
		r1, sig := testSignData(c, cfg)
		p1Sig = sig
		r2, sm := testSignMessage(c, cfg)
		p7Sig = sm
		return []Result{r1, r2}
	})

	runGroup("验签接口", &s, func() []Result {
		r1 := testVerifySignedData(c, cfg, cert, p1Sig)
		r2 := testVerifySignedMessage(c, cfg, p7Sig)
		return []Result{r1, r2}
	})

	runGroup("数字信封", &s, func() []Result {
		r1, ed := testEnvelopeEnc(c, cfg, cfg.CertID)
		envData = ed
		r2 := testEnvelopeDec(c, cfg, cfg.CertID, envData)
		return []Result{r1, r2}
	})

	s.Total = time.Since(start)
	return s
}

// runCert 仅运行证书相关接口
func runCert(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("证书接口", &s, func() []Result {
		r1, cert := testExportCert(c, cfg, cfg.Identification)
		return []Result{r1, testValidateCert(c, cfg, cert), testParseCert(c, cfg, cert)}
	})
	s.Total = time.Since(start)
	return s
}

// runDigest 仅运行摘要接口
func runDigest(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("摘要接口", &s, func() []Result { return []Result{testDigest(c, cfg)} })
	s.Total = time.Since(start)
	return s
}

// runSign 仅运行签名接口
func runSign(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("签名接口", &s, func() []Result {
		r1, _ := testSignData(c, cfg)
		r2, _ := testSignMessage(c, cfg)
		return []Result{r1, r2}
	})
	s.Total = time.Since(start)
	return s
}

// runVerify 运行 P1 验签接口（链式：ExportCert → SignData → VerifySignedData）
func runVerify(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("验签接口 (P1)", &s, func() []Result {
		r1, cert := testExportCert(c, cfg, cfg.Identification)
		r2, sig := testSignData(c, cfg)
		r3 := testVerifySignedData(c, cfg, cert, sig)
		return []Result{r1, r2, r3}
	})
	s.Total = time.Since(start)
	return s
}

// runEnvelope 仅运行数字信封接口
func runEnvelope(cfg *Config) Summary {
	c := newHTTPClient(cfg)
	s := Summary{}
	start := time.Now()
	runGroup("数字信封", &s, func() []Result {
		r1, ed := testEnvelopeEnc(c, cfg, cfg.CertID)
		return []Result{r1, testEnvelopeDec(c, cfg, cfg.CertID, ed)}
	})
	s.Total = time.Since(start)
	return s
}

// ─────────────────────────────────────────────
// main
// ─────────────────────────────────────────────

func main() {
	envFile := flag.String("env-file", ".env", "配置文件路径（.env 格式）")
	baseURL := flag.String("base-url", "", "服务器地址（覆盖配置文件，如 http://<your-svs-ip>）")
	keyIdx := flag.String("key-index", "", "密钥索引（覆盖配置文件）")
	keyVal := flag.String("key-value", "", "密钥访问码（覆盖配置文件）")
	ident := flag.String("identification", "", "证书标识 base64（覆盖配置文件）")
	certID := flag.String("cert-id", "", "加密证书标识 base64（覆盖配置文件）")
	certArg := flag.String("cert", "", "证书 base64（用于 --run cert-info 或 --run local-verify）")
	pubKeyArg := flag.String("pubkey", "", "SPKI 公钥 base64（用于 --run local-verify，与 --cert 互斥）")
	msgArg := flag.String("msg", "", "待验签原文 base64（用于 --run local-verify）")
	eValueArg := flag.String("e-value", "", "预计算 E 值 base64（用于 --run local-verify，与 --msg 互斥，跳过 Z+SM3）")
	sigArg := flag.String("signature", "", "签名值 base64（用于 --run local-verify）")
	run := flag.String("run", "all", "运行分组: all | cert | digest | sign | verify | envelope | diagnose | cert-info | local-verify")
	showCurl := flag.Bool("show-curl", false, "输出每个请求等价的 curl 命令")
	flag.Parse()

	// 加载配置
	cfg := loadConfig(*envFile)
	if *baseURL != "" {
		cfg.BaseURL = *baseURL
	}
	if *keyIdx != "" {
		cfg.KeyIndex = *keyIdx
	}
	if *keyVal != "" {
		cfg.KeyValue = *keyVal
	}
	if *ident != "" {
		cfg.Identification = *ident
	}
	if *certID != "" {
		cfg.CertID = *certID
	}
	if *certArg != "" {
		cfg.Cert = *certArg
	}
	if *pubKeyArg != "" {
		cfg.PubKey = *pubKeyArg
	}
	if *msgArg != "" {
		cfg.Msg = *msgArg
	}
	if *eValueArg != "" {
		cfg.EValue = *eValueArg
	}
	if *sigArg != "" {
		cfg.Signature = *sigArg
	}
	cfg.ShowCurl = *showCurl

	// 打印头部信息
	fmt.Printf("\n%s%s═══════════════════════════════════════════════%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s  纽创信安 XC-M30W 签名验签服务器接口测试%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("%s%s═══════════════════════════════════════════════%s\n", colorBold, colorCyan, colorReset)
	fmt.Printf("  服务器  : %s\n", cfg.BaseURL)
	fmt.Printf("  配置文件: %s\n", *envFile)
	fmt.Printf("  运行分组: %s\n", *run)
	fmt.Printf("  密钥索引: %s\n", cfg.KeyIndex)
	fmt.Println("───────────────────────────────────────────────")

	// 执行测试
	var summary Summary
	switch *run {
	case "all":
		summary = runAll(cfg)
	case "cert":
		summary = runCert(cfg)
	case "digest":
		summary = runDigest(cfg)
	case "sign":
		summary = runSign(cfg)
	case "verify":
		summary = runVerify(cfg)
	case "envelope":
		summary = runEnvelope(cfg)
	case "diagnose":
		summary = runDiagnose(cfg)
	case "cert-info":
		summary = runCertInfo(cfg)
	case "local-verify":
		summary = runLocalVerify(cfg)
	default:
		fmt.Fprintf(os.Stderr, "%s[ERROR] 未知分组: %q，可选值: all|cert|digest|sign|verify|envelope|diagnose|cert-info%s\n",
			colorRed, *run, colorReset)
		flag.Usage()
		os.Exit(2)
	}

	// 打印汇总
	fmt.Printf("\n%s───────────────────────────────────────────────%s\n", colorBold, colorReset)
	statusColor := colorGreen
	statusText := "全部通过"
	if summary.Fail > 0 {
		statusColor = colorRed
		statusText = "存在失败"
	}
	fmt.Printf("  状态  : %s%s%s\n", statusColor, statusText, colorReset)
	fmt.Printf("  通过  : %s%d%s\n", colorGreen, summary.Pass, colorReset)
	fmt.Printf("  失败  : %s%d%s\n", colorRed, summary.Fail, colorReset)
	fmt.Printf("  跳过  : %s%d%s\n", colorYellow, summary.Skip, colorReset)
	fmt.Printf("  耗时  : %v\n", summary.Total.Round(time.Millisecond))
	fmt.Printf("%s═══════════════════════════════════════════════%s\n\n", colorBold, colorReset)

	if summary.Fail > 0 {
		os.Exit(1)
	}
}
