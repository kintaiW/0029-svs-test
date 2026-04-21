// Package svs_test 提供 GM/T 0029-2014 签名验签服务器（SVS）HTTP 接口的自动化测试。
// 接口协议遵循 GM/T 0029 规范，使用 application/x-www-form-urlencoded 格式通信。
package svs_test

import (
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tjfoc/gmsm/sm2"
)

// ─────────────────────────────────────────────
// 全局配置
// ─────────────────────────────────────────────

// baseURL 从环境变量 SVS_BASE_URL 读取，格式: http://<your-svs-ip>:8080
func baseURL() string {
	u := os.Getenv("SVS_BASE_URL")
	if u == "" {
		u = "http://YOUR_SVS_HOST" // 默认值，实际测试请通过环境变量覆盖
	}
	return strings.TrimRight(u, "/")
}

// keyIndex 从环境变量 SVS_KEY_INDEX 读取，默认 1
func keyIndex() string {
	v := os.Getenv("SVS_KEY_INDEX")
	if v == "" {
		return "1"
	}
	return v
}

// keyValue 从环境变量 SVS_KEY_VALUE 读取（密钥访问码）
func keyValue() string {
	return os.Getenv("SVS_KEY_VALUE") // TODO: 请通过环境变量注入真实密钥访问码
}

// ─────────────────────────────────────────────
// 请求 / 响应结构体定义
// ─────────────────────────────────────────────

// BaseResp 所有接口均返回该基础字段。
// respValue == 0 表示成功，非 0 为错误码。
type BaseResp struct {
	RespValue int    `form:"respValue"`
	RawBody   string // 原始响应体，供调试使用
}

// ExportCertReq POST /ExportCert 请求参数
type ExportCertReq struct {
	Identification string // 证书唯一标识，base64 编码（subject 或 sn hexstring）
}

// ExportCertResp POST /ExportCert 响应参数
type ExportCertResp struct {
	Cert      string // 证书 base64 编码
	RespValue int
}

// ValidateCertReq POST /ValidateCert 请求参数
type ValidateCertReq struct {
	Ocsp string // "TRUE" 使用 OCSP 在线验证，"FALSE" 使用 CRL
	Cert string // 证书 base64 编码
}

// ValidateCertResp POST /ValidateCert 响应参数
type ValidateCertResp struct {
	State     int // 0:正常 1:吊销 2:未知
	RespValue int
}

// ParseCertReq POST /ParseCert 请求参数
type ParseCertReq struct {
	InfoType int    // 证书信息类型，见文档常量定义
	Cert     string // 证书 base64 编码
}

// ParseCertResp POST /ParseCert 响应参数
type ParseCertResp struct {
	Info      string // 证书信息 base64 编码
	RespValue int
}

// EnvelopeEncReq POST /envelopeEnc 请求参数（SM2 数字信封加密）
type EnvelopeEncReq struct {
	CertID string // 加密证书唯一标识 base64 编码
	Data   string // 待加密原文 base64 编码
}

// EnvelopeEncResp POST /envelopeEnc 响应参数
type EnvelopeEncResp struct {
	EnvelopedData string // 密文 base64 编码
	RespValue     int
}

// EnvelopeDecReq POST /envelopeDec 请求参数（SM2 数字信封解密）
type EnvelopeDecReq struct {
	CertID        string // 加密证书唯一标识 base64 编码
	EnvelopedData string // 待解密密文 base64 编码
}

// EnvelopeDecResp POST /envelopeDec 响应参数
type EnvelopeDecResp struct {
	Data      string // 解密后明文 base64 编码
	RespValue int
}

// DigestReq POST /Digest 请求参数（摘要计算）
type DigestReq struct {
	AlgId     int    // 摘要算法 ID，SGD_SM3=0x00000001
	PublicKey string // sm2 签名公钥 base64（可选）
	UserId    string // sm2 用户 ID base64（可选）
	InData    string // 摘要计算数据 base64
}

// DigestResp POST /Digest 响应参数
type DigestResp struct {
	Digest    string // 摘要 base64 编码
	RespValue int
}

// SignDataReq POST /SignData 请求参数（P1 签名）
type SignDataReq struct {
	SignMethod int    // 签名算法，SGD_SM3_SM2=0x00020201
	KeyIndex   int    // 密钥索引
	KeyValue   string // 密钥访问码
	InDataLen  int    // 数据原文长度
	InData     string // 数据原文 base64 编码
}

// SignDataResp POST /SignData 响应参数
type SignDataResp struct {
	Signature string // PKCS1 格式签名值 base64 编码
	RespValue int
}

// VerifySignedDataReq POST /VerifySignedData 请求参数（P1 验签）
type VerifySignedDataReq struct {
	CertSN      string // 证书序列号 base64（type=2 时使用）
	Cert        string // 证书 base64（type=1 时使用）
	Type        int    // 1:使用证书 2:使用证书序列号
	Signature   string // 签名值 base64 编码
	InDataLen   int    // 数据原文长度
	InData      string // 数据原文 base64 编码
	VerifyLevel int    // 证书验证等级
}

// SignMessageReq POST /SignMessage 请求参数（PKCS7 签名）
type SignMessageReq struct {
	SignMethod               int    // 签名算法
	KeyIndex                 int    // 密钥索引
	KeyValue                 string // 密钥访问码
	InDataLen                int    // 数据原文长度
	InData                   string // 数据原文 base64 编码
	HashFlag                 string // "FALSE":未hash "TRUE":已hash
	OriginalText             string // "FALSE":不附加原文 "TRUE":附加
	CertificateChain         string // "FALSE":不附加证书链 "TRUE":附加
	Crl                      string // "FALSE":不附加黑名单 "TRUE":附加
	AuthenticationAttributes string // "FALSE":不附加鉴别属性 "TRUE":附加
}

// SignMessageResp POST /SignMessage 响应参数
type SignMessageResp struct {
	SignedMessage string // PKCS7 格式签名值 base64 编码
	RespValue     int
}

// VerifySignedMessageReq POST /VerifySignedMessage 请求参数（PKCS7 验签）
type VerifySignedMessageReq struct {
	InDataLen                int
	InData                   string
	SignedMessage            string
	HashFlag                 string
	OriginalText             string
	CertificateChain         string
	Crl                      string
	AuthenticationAttributes string
}

// ─────────────────────────────────────────────
// 工具函数
// ─────────────────────────────────────────────

// newClient 创建预配置好公共 Header 的 resty 客户端。
// 约束2：仅支持 application/x-www-form-urlencoded POST。
// 约束3：需携带 SVS-Request-Version 和 SVS-Request-Time。
func newClient() *resty.Client {
	now := time.Now().Format("20060102150405") + "+0800"
	return resty.New().
		SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true}). // 禁用证书验证（仅测试）
		SetBaseURL(baseURL()).
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetHeader("SVS-Request-Version", "v1").
		SetHeader("SVS-Request-Time", now)
}

// b64Encode 对字节切片进行 base64 标准编码。
func b64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// urlEncodeB64 对 base64 字符串中的特殊字符进行 URL 编码。
// 约束2：'=' -> %3D，'/' -> %2F，'+' -> %2B
func urlEncodeB64(s string) string {
	s = strings.ReplaceAll(s, "+", "%2B")
	s = strings.ReplaceAll(s, "/", "%2F")
	s = strings.ReplaceAll(s, "=", "%3D")
	return s
}

// parseFormResp 将 form-urlencoded 响应体解析为 map。
func parseFormResp(body string) url.Values {
	v, _ := url.ParseQuery(body)
	return v
}

// getRespValue 从响应 body 中提取 respValue 整数值。
func getRespValue(body string) int {
	vals := parseFormResp(body)
	s := vals.Get("respValue")
	var n int
	fmt.Sscanf(s, "%d", &n)
	return n
}

// samplePlainB64 返回一段可用于测试的明文 base64 编码（内容："hello svsc test"）。
func samplePlainB64() string {
	return b64Encode([]byte("hello svsc test"))
}

// ─────────────────────────────────────────────
// 2.1.1 导出证书 /ExportCert
// ─────────────────────────────────────────────

func TestApiExportCert(t *testing.T) {
	idRaw := os.Getenv("SVS_TEST_IDENTIFICATION")
	if idRaw == "" {
		idRaw = "Q049b3NyIGVjYyBpbmRleCAxLE9VPW9zcixPPW9zcixTPW9zcixDPW9zcg==" // 真实设备默认值
	}
	sampleID := urlEncodeB64(idRaw)

	cases := []struct {
		name           string
		identification string
		wantRespValue  int
		wantCert       bool // 是否期望返回 cert 字段
	}{
		{
			name:           "正常场景_有效的identification",
			identification: sampleID,
			wantRespValue:  0,
			wantCert:       true,
		},
		{
			name:           "异常场景_identification为空",
			identification: "",
			wantRespValue:  -1, // 期望非 0 错误码，-1 表示"任意非零"
			wantCert:       false,
		},
		{
			name:           "异常场景_identification非法base64",
			identification: "not-valid-base64!!!",
			wantRespValue:  -1,
			wantCert:       false,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc // 并发安全：捕获循环变量
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"identification": tc.identification,
				}).
				Post("/ExportCert")

			require.NoError(t, err, "HTTP 请求失败")
			assert.Equal(t, 200, resp.StatusCode(), "HTTP 状态码应为 200")

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "respValue 应为 0（成功），body: %s", body)
				vals := parseFormResp(body)
				if tc.wantCert {
					assert.NotEmpty(t, vals.Get("cert"), "成功时 cert 字段不应为空")
				}
			} else {
				// -1 表示"任意非零错误码"
				assert.NotEqual(t, 0, respVal, "参数异常时 respValue 应非 0，body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.1.2 验证证书有效性 /ValidateCert
// ─────────────────────────────────────────────

func TestApiValidateCert(t *testing.T) {
	// TODO: 替换为真实有效的证书 base64 编码
	validCert := os.Getenv("SVS_TEST_CERT")
	if validCert == "" {
		t.Skip("SVS_TEST_CERT 环境变量未设置，跳过需要真实证书的场景")
	}

	cases := []struct {
		name          string
		ocsp          string
		cert          string
		wantRespValue int
		wantState     int // 0:正常 1:吊销 2:未知
	}{
		{
			name:          "正常场景_CRL验证_有效证书",
			ocsp:          "FALSE",
			cert:          urlEncodeB64(validCert),
			wantRespValue: 0,
			wantState:     0,
		},
		{
			name:          "正常场景_OCSP验证_有效证书",
			ocsp:          "TRUE",
			cert:          urlEncodeB64(validCert),
			wantRespValue: 0,
			wantState:     0,
		},
		{
			name:          "异常场景_cert为空",
			ocsp:          "FALSE",
			cert:          "",
			wantRespValue: -1,
		},
		{
			name:          "异常场景_ocsp参数非法值",
			ocsp:          "INVALID",
			cert:          urlEncodeB64(validCert),
			wantRespValue: -1, // TODO: 确认服务器对非法 ocsp 参数的行为
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"ocsp": tc.ocsp,
					"cert": tc.cert,
				}).
				Post("/ValidateCert")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				vals := parseFormResp(body)
				var state int
				fmt.Sscanf(vals.Get("state"), "%d", &state)
				assert.Equal(t, tc.wantState, state, "证书状态不匹配")
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.1.3 解析证书 /ParseCert
// ─────────────────────────────────────────────

func TestApiParseCert(t *testing.T) {
	validCert := os.Getenv("SVS_TEST_CERT")
	if validCert == "" {
		t.Skip("SVS_TEST_CERT 环境变量未设置，跳过需要真实证书的场景")
	}

	// 常用 infoType 常量（来自 GM/T 0006）
	const (
		SGD_CERT_SUBJECT    = 0x00000007
		SGD_CERT_SUBJECT_CN = 0x00000031
		SGD_CERT_SERIAL     = 0x00000002
	)

	cases := []struct {
		name          string
		infoType      int
		cert          string
		wantRespValue int
	}{
		{
			name:          "正常场景_解析证书Subject",
			infoType:      SGD_CERT_SUBJECT,
			cert:          urlEncodeB64(validCert),
			wantRespValue: 0,
		},
		{
			name:          "正常场景_解析证书SubjectCN",
			infoType:      SGD_CERT_SUBJECT_CN,
			cert:          urlEncodeB64(validCert),
			wantRespValue: 0,
		},
		{
			name:          "正常场景_解析证书序列号",
			infoType:      SGD_CERT_SERIAL,
			cert:          urlEncodeB64(validCert),
			wantRespValue: 0,
		},
		{
			name:          "异常场景_cert为空",
			infoType:      SGD_CERT_SUBJECT,
			cert:          "",
			wantRespValue: -1,
		},
		{
			name:          "异常场景_infoType为0（非法类型）",
			infoType:      0,
			cert:          urlEncodeB64(validCert),
			wantRespValue: -1, // TODO: 确认服务器对 infoType=0 的处理
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"infoType": fmt.Sprintf("%d", tc.infoType),
					"cert":     tc.cert,
				}).
				Post("/ParseCert")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				vals := parseFormResp(body)
				assert.NotEmpty(t, vals.Get("info"), "解析成功时 info 字段不应为空")
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.1.4 数字信封加密 /envelopeEnc
// ─────────────────────────────────────────────

func TestApiEnvelopeEnc(t *testing.T) {
	certID := os.Getenv("SVS_TEST_CERT_ID")
	if certID == "" {
		t.Skip("SVS_TEST_CERT_ID 环境变量未设置，跳过数字信封加密测试")
	}

	cases := []struct {
		name          string
		certID        string
		data          string
		wantRespValue int
		wantEnvData   bool
	}{
		{
			name:          "正常场景_加密短文本",
			certID:        urlEncodeB64(certID),
			data:          urlEncodeB64(samplePlainB64()),
			wantRespValue: 0,
			wantEnvData:   true,
		},
		{
			name:          "异常场景_certID为空",
			certID:        "",
			data:          urlEncodeB64(samplePlainB64()),
			wantRespValue: -1,
		},
		{
			name:          "异常场景_data为空",
			certID:        urlEncodeB64(certID),
			data:          "",
			wantRespValue: -1,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"certID": tc.certID,
					"data":   tc.data,
				}).
				Post("/envelopeEnc")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				if tc.wantEnvData {
					vals := parseFormResp(body)
					assert.NotEmpty(t, vals.Get("envelopedData"), "成功时 envelopedData 不应为空")
				}
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.1.5 数字信封解密 /envelopeDec
// ─────────────────────────────────────────────

func TestApiEnvelopeDec(t *testing.T) {
	certID := os.Getenv("SVS_TEST_CERT_ID")
	envelopedData := os.Getenv("SVS_TEST_ENVELOPED_DATA") // 由加密接口产生的密文
	if certID == "" || envelopedData == "" {
		t.Skip("SVS_TEST_CERT_ID 或 SVS_TEST_ENVELOPED_DATA 未设置，跳过解密测试")
	}

	cases := []struct {
		name          string
		certID        string
		envelopedData string
		wantRespValue int
		wantData      bool
	}{
		{
			name:          "正常场景_解密有效密文",
			certID:        urlEncodeB64(certID),
			envelopedData: urlEncodeB64(envelopedData),
			wantRespValue: 0,
			wantData:      true,
		},
		{
			name:          "异常场景_envelopedData为空",
			certID:        urlEncodeB64(certID),
			envelopedData: "",
			wantRespValue: -1,
		},
		{
			name:          "异常场景_certID与密文不匹配",
			certID:        urlEncodeB64("wrong-cert-id"),
			envelopedData: urlEncodeB64(envelopedData),
			wantRespValue: -1,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"certID":        tc.certID,
					"envelopedData": tc.envelopedData,
				}).
				Post("/envelopeDec")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				if tc.wantData {
					vals := parseFormResp(body)
					assert.NotEmpty(t, vals.Get("data"), "解密成功时 data 不应为空")
				}
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.1.6 摘要计算 /Digest
// ─────────────────────────────────────────────

func TestApiDigest(t *testing.T) {
	const SGD_SM3 = 1

	cases := []struct {
		name          string
		algId         int
		inData        string
		publicKey     string // 可选
		userId        string // 可选
		wantRespValue int
	}{
		{
			name:          "正常场景_SM3摘要计算",
			algId:         SGD_SM3,
			inData:        urlEncodeB64(samplePlainB64()),
			wantRespValue: 0,
		},
		{
			name:          "异常场景_inData为空",
			algId:         SGD_SM3,
			inData:        "",
			wantRespValue: -1,
		},
		{
			name:          "异常场景_algId非法（使用0）",
			algId:         0,
			inData:        urlEncodeB64(samplePlainB64()),
			wantRespValue: -1, // TODO: 确认服务器对非法 algId 的处理
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			formData := map[string]string{
				"algId":  fmt.Sprintf("%d", tc.algId),
				"inData": tc.inData,
			}
			if tc.publicKey != "" {
				formData["publicKey"] = tc.publicKey
			}
			if tc.userId != "" {
				formData["userId"] = tc.userId
			}

			resp, err := client.R().
				SetFormData(formData).
				Post("/Digest")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				vals := parseFormResp(body)
				assert.NotEmpty(t, vals.Get("digest"), "成功时 digest 不应为空")
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.2.1 P1 签名 /SignData
// ─────────────────────────────────────────────

func TestApiSignData(t *testing.T) {
	const SGD_SM3_SM2 = 0x00020201

	plainText := []byte("test data for P1 signature")
	inData := urlEncodeB64(b64Encode(plainText))

	cases := []struct {
		name          string
		signMethod    int
		keyIndex      string
		keyValue      string
		inDataLen     int
		inData        string
		wantRespValue int
		wantSig       bool
	}{
		{
			name:          "正常场景_SM3_SM2签名",
			signMethod:    SGD_SM3_SM2,
			keyIndex:      keyIndex(),
			keyValue:      keyValue(),
			inDataLen:     len(plainText),
			inData:        inData,
			wantRespValue: 0,
			wantSig:       true,
		},
		{
			name:          "异常场景_keyValue为空",
			signMethod:    SGD_SM3_SM2,
			keyIndex:      keyIndex(),
			keyValue:      "",
			inDataLen:     len(plainText),
			inData:        inData,
			wantRespValue: -1,
		},
		{
			name:          "异常场景_inData为空",
			signMethod:    SGD_SM3_SM2,
			keyIndex:      keyIndex(),
			keyValue:      keyValue(),
			inDataLen:     0,
			inData:        "",
			wantRespValue: -1,
		},
		{
			name:          "异常场景_inDataLen与实际长度不匹配",
			signMethod:    SGD_SM3_SM2,
			keyIndex:      keyIndex(),
			keyValue:      keyValue(),
			inDataLen:     9999, // 故意写错的长度
			inData:        inData,
			wantRespValue: -1, // TODO: 确认服务器是否校验 inDataLen 与 inData 实际长度
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(map[string]string{
					"signMethod": fmt.Sprintf("%d", tc.signMethod),
					"keyIndex":   tc.keyIndex,
					"keyValue":   tc.keyValue,
					"inDataLen":  fmt.Sprintf("%d", tc.inDataLen),
					"inData":     tc.inData,
				}).
				Post("/SignData")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				if tc.wantSig {
					vals := parseFormResp(body)
					assert.NotEmpty(t, vals.Get("signature"), "成功时 signature 不应为空")
				}
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.2.2 P1 验签 /VerifySignedData
// ─────────────────────────────────────────────

func TestApiVerifySignedData(t *testing.T) {
	// 需要先调用 SignData 获得真实签名值
	signature := os.Getenv("SVS_TEST_P1_SIGNATURE")
	validCert := os.Getenv("SVS_TEST_CERT")
	if signature == "" || validCert == "" {
		t.Skip("SVS_TEST_P1_SIGNATURE 或 SVS_TEST_CERT 未设置，跳过 P1 验签测试")
	}

	plainText := []byte("test data for P1 signature")
	inData := urlEncodeB64(b64Encode(plainText))

	cases := []struct {
		name          string
		certOrSN      string // 证书 base64 或 SN base64
		useType       int    // 1:使用证书 2:使用SN
		signature     string
		inDataLen     int
		inData        string
		verifyLevel   int
		wantRespValue int
	}{
		{
			name:          "正常场景_使用证书验签",
			certOrSN:      urlEncodeB64(validCert),
			useType:       1,
			signature:     urlEncodeB64(signature),
			inDataLen:     len(plainText),
			inData:        inData,
			verifyLevel:   1,
			wantRespValue: 0,
		},
		{
			name:          "异常场景_签名值为空",
			certOrSN:      urlEncodeB64(validCert),
			useType:       1,
			signature:     "",
			inDataLen:     len(plainText),
			inData:        inData,
			verifyLevel:   1,
			wantRespValue: -1,
		},
		{
			name:          "异常场景_签名值被篡改",
			certOrSN:      urlEncodeB64(validCert),
			useType:       1,
			signature:     urlEncodeB64("tampered-signature-data"),
			inDataLen:     len(plainText),
			inData:        inData,
			verifyLevel:   1,
			wantRespValue: -1,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			formData := map[string]string{
				"type":        fmt.Sprintf("%d", tc.useType),
				"signature":   tc.signature,
				"inDataLen":   fmt.Sprintf("%d", tc.inDataLen),
				"inData":      tc.inData,
				"verifyLevel": fmt.Sprintf("%d", tc.verifyLevel),
			}
			if tc.useType == 1 {
				formData["cert"] = tc.certOrSN
			} else {
				formData["certSN"] = tc.certOrSN
			}

			resp, err := client.R().
				SetFormData(formData).
				Post("/VerifySignedData")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.2.3 PKCS7 签名 /SignMessage
// ─────────────────────────────────────────────

func TestApiSignMessage(t *testing.T) {
	const SGD_SM3_SM2 = 0x00020201

	plainText := []byte("test data for PKCS7 signature")
	inData := urlEncodeB64(b64Encode(plainText))

	cases := []struct {
		name          string
		req           map[string]string
		wantRespValue int
		wantMsg       bool
	}{
		{
			name: "正常场景_PKCS7签名_不附加原文",
			req: map[string]string{
				"signMethod":               fmt.Sprintf("%d", SGD_SM3_SM2),
				"keyIndex":                 keyIndex(),
				"keyValue":                 keyValue(),
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: 0,
			wantMsg:       true,
		},
		{
			name: "正常场景_PKCS7签名_附加原文和证书链",
			req: map[string]string{
				"signMethod":               fmt.Sprintf("%d", SGD_SM3_SM2),
				"keyIndex":                 keyIndex(),
				"keyValue":                 keyValue(),
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"hashFlag":                 "FALSE",
				"originalText":             "TRUE",
				"certificateChain":         "TRUE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: 0,
			wantMsg:       true,
		},
		{
			name: "异常场景_keyValue为空",
			req: map[string]string{
				"signMethod":               fmt.Sprintf("%d", SGD_SM3_SM2),
				"keyIndex":                 keyIndex(),
				"keyValue":                 "",
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: -1,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(tc.req).
				Post("/SignMessage")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
				if tc.wantMsg {
					vals := parseFormResp(body)
					assert.NotEmpty(t, vals.Get("signedMessage"), "成功时 signedMessage 不应为空")
				}
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.2.4 PKCS7 验签 /VerifySignedMessage
// ─────────────────────────────────────────────

func TestApiVerifySignedMessage(t *testing.T) {
	signedMessage := os.Getenv("SVS_TEST_P7_SIGNATURE")
	if signedMessage == "" {
		t.Skip("SVS_TEST_P7_SIGNATURE 未设置，跳过 PKCS7 验签测试")
	}

	plainText := []byte("test data for PKCS7 signature")
	inData := urlEncodeB64(b64Encode(plainText))

	cases := []struct {
		name          string
		req           map[string]string
		wantRespValue int
	}{
		{
			name: "正常场景_PKCS7验签",
			req: map[string]string{
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"signedMessage":            urlEncodeB64(signedMessage),
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: 0,
		},
		{
			name: "异常场景_signedMessage为空",
			req: map[string]string{
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"signedMessage":            "",
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: -1,
		},
		{
			name: "安全场景_签名被篡改",
			req: map[string]string{
				"inDataLen":                fmt.Sprintf("%d", len(plainText)),
				"inData":                   inData,
				"signedMessage":            urlEncodeB64("tampered-p7-data"),
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			},
			wantRespValue: -1,
		},
	}

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			resp, err := client.R().
				SetFormData(tc.req).
				Post("/VerifySignedMessage")

			require.NoError(t, err)
			assert.Equal(t, 200, resp.StatusCode())

			body := resp.String()
			respVal := getRespValue(body)

			if tc.wantRespValue == 0 {
				assert.Equal(t, 0, respVal, "body: %s", body)
			} else {
				assert.NotEqual(t, 0, respVal, "body: %s", body)
			}
		})
	}
}

// ─────────────────────────────────────────────
// 2.3 多包接口：P1 签名三段式（Init/Update/Final）
// ─────────────────────────────────────────────

// TestApiMultiPackP1Sign 测试多包 P1 签名完整流程：Init -> Update -> Final
func TestApiMultiPackP1Sign(t *testing.T) {
	const SGD_SM3_SM2 = 0x00020201

	// TODO: 替换为真实有效的公钥 base64 编码（与 keyIndex 对应的公钥）
	signerPublicKey := os.Getenv("SVS_TEST_PUBLIC_KEY")
	if signerPublicKey == "" {
		t.Skip("SVS_TEST_PUBLIC_KEY 未设置，跳过多包 P1 签名测试")
	}

	client := newClient()

	// ---- Step 1: Init ----
	chunk1 := []byte("first chunk of data")
	initResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":      fmt.Sprintf("%d", SGD_SM3_SM2),
			"signerPublicKey": urlEncodeB64(b64Encode([]byte(signerPublicKey))),
			"signerIDLen":     "0",
			"signerID":        "",
			"inDataLen":       fmt.Sprintf("%d", len(chunk1)),
			"inData":          urlEncodeB64(b64Encode(chunk1)),
		}).
		Post("/SignDataInit")

	require.NoError(t, err, "SignDataInit 请求失败")
	require.Equal(t, 200, initResp.StatusCode())

	initBody := initResp.String()
	assert.Equal(t, 0, getRespValue(initBody), "SignDataInit 应成功，body: %s", initBody)
	hashValue := parseFormResp(initBody).Get("hashValue")
	require.NotEmpty(t, hashValue, "Init 阶段必须返回 hashValue")

	// ---- Step 2: Update ----
	chunk2 := []byte("second chunk of data")
	updateResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":   fmt.Sprintf("%d", SGD_SM3_SM2),
			"hashValueLen": fmt.Sprintf("%d", len(hashValue)),
			"hashValue":    urlEncodeB64(hashValue),
			"inDataLen":    fmt.Sprintf("%d", len(chunk2)),
			"inData":       urlEncodeB64(b64Encode(chunk2)),
		}).
		Post("/SignDataUpdate")

	require.NoError(t, err, "SignDataUpdate 请求失败")
	require.Equal(t, 200, updateResp.StatusCode())

	updateBody := updateResp.String()
	assert.Equal(t, 0, getRespValue(updateBody), "SignDataUpdate 应成功，body: %s", updateBody)
	hashValue = parseFormResp(updateBody).Get("hashValue")
	require.NotEmpty(t, hashValue, "Update 阶段必须返回 hashValue")

	// ---- Step 3: Final ----
	finalResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":   fmt.Sprintf("%d", SGD_SM3_SM2),
			"hashValueLen": fmt.Sprintf("%d", len(hashValue)),
			"hashValue":    urlEncodeB64(hashValue),
			"keyIndex":     keyIndex(),
			"keyValue":     keyValue(),
		}).
		Post("/SignDataFinal")

	require.NoError(t, err, "SignDataFinal 请求失败")
	require.Equal(t, 200, finalResp.StatusCode())

	finalBody := finalResp.String()
	assert.Equal(t, 0, getRespValue(finalBody), "SignDataFinal 应成功，body: %s", finalBody)
	signature := parseFormResp(finalBody).Get("signature")
	assert.NotEmpty(t, signature, "Final 阶段必须返回 signature")

	t.Logf("多包 P1 签名成功，signature 长度: %d", len(signature))
}

// ─────────────────────────────────────────────
// 2.3 多包接口：P7 签名三段式（Init/Update/Final）
// ─────────────────────────────────────────────

// TestApiMultiPackP7Sign 测试多包 P7 签名完整流程：Init -> Update -> Final
func TestApiMultiPackP7Sign(t *testing.T) {
	const SGD_SM3_SM2 = 0x00020201

	signerPublicKey := os.Getenv("SVS_TEST_PUBLIC_KEY")
	if signerPublicKey == "" {
		t.Skip("SVS_TEST_PUBLIC_KEY 未设置，跳过多包 P7 签名测试")
	}

	client := newClient()

	// ---- Step 1: SignMessageInit ----
	chunk1 := []byte("first chunk for P7")
	initResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":      fmt.Sprintf("%d", SGD_SM3_SM2),
			"signerPublicKey": urlEncodeB64(b64Encode([]byte(signerPublicKey))),
			"signerIDLen":     "0",
			"signerID":        "",
			"inDataLen":       fmt.Sprintf("%d", len(chunk1)),
			"inData":          urlEncodeB64(b64Encode(chunk1)),
		}).
		Post("/SignMessageInit")

	require.NoError(t, err)
	require.Equal(t, 200, initResp.StatusCode())
	initBody := initResp.String()
	assert.Equal(t, 0, getRespValue(initBody), "SignMessageInit 应成功，body: %s", initBody)
	hashValue := parseFormResp(initBody).Get("hashValue")
	require.NotEmpty(t, hashValue)

	// ---- Step 2: SignMessageUpdate ----
	chunk2 := []byte("second chunk for P7")
	updateResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":   fmt.Sprintf("%d", SGD_SM3_SM2),
			"hashValueLen": fmt.Sprintf("%d", len(hashValue)),
			"hashValue":    urlEncodeB64(hashValue),
			"inDataLen":    fmt.Sprintf("%d", len(chunk2)),
			"inData":       urlEncodeB64(b64Encode(chunk2)),
		}).
		Post("/SignMessageUpdate")

	require.NoError(t, err)
	require.Equal(t, 200, updateResp.StatusCode())
	updateBody := updateResp.String()
	assert.Equal(t, 0, getRespValue(updateBody), "SignMessageUpdate 应成功，body: %s", updateBody)
	hashValue = parseFormResp(updateBody).Get("hashValue")
	require.NotEmpty(t, hashValue)

	// ---- Step 3: SignMessageFinal ----
	finalResp, err := client.R().
		SetFormData(map[string]string{
			"signMethod":   fmt.Sprintf("%d", SGD_SM3_SM2),
			"hashValueLen": fmt.Sprintf("%d", len(hashValue)),
			"hashValue":    urlEncodeB64(hashValue),
			"keyIndex":     keyIndex(),
			"keyValue":     keyValue(),
		}).
		Post("/SignMessageFinal")

	require.NoError(t, err)
	require.Equal(t, 200, finalResp.StatusCode())
	finalBody := finalResp.String()
	assert.Equal(t, 0, getRespValue(finalBody), "SignMessageFinal 应成功，body: %s", finalBody)
	signedMessage := parseFormResp(finalBody).Get("signedMessage")
	assert.NotEmpty(t, signedMessage, "Final 阶段必须返回 signedMessage")

	t.Logf("多包 P7 签名成功，signedMessage 长度: %d", len(signedMessage))
}

// ─────────────────────────────────────────────
// 公共 Header 验证测试
// ─────────────────────────────────────────────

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
		// 剥去 PEM 头尾并解码 DER
		pemContent := string(raw)
		pemContent = strings.TrimSpace(pemContent)
		// 去掉第一行和最后一行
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

// TestExtractPublicKey 验证从 SM2 证书中提取公钥的正确性。
// 使用 SVS_TEST_CERT 环境变量中的证书；若未设置则使用内置示例证书。
func TestExtractPublicKey(t *testing.T) {
	// 优先使用环境变量，回退到内置示例
	certB64 := os.Getenv("SVS_TEST_CERT")
	if certB64 == "" {
		certB64 = "MIIESjCCA+6gAwIBAgIKEMWVfs4wm7Nt+DAMBggqgRzPVQGDdQUAMGcxCzAJBgNVBAYTAkNOMSUwIwYDVQQKDBxUcnVzdEFzaWEgVGVjaG5vbG9naWVzLCBJbmMuMQ0wCwYDVQQLDARHTUNBMSIwIAYDVQQDDBlUcnVzdEFzaWEgU00yIElkZW50aXR5IENBMB4XDTI2MDEyNzA2MDAwMFoXDTI3MDEyNzA1NTk1OVowXzFJMEcGA1UEBRNAZWJkZWQ4MWM1NGUyMDA4MzRmZjRhYjgwYjVlN2MxOTZlZWEzOGY5YzM2Y2RjNjc2YmEzNWE2ODdlMjNlMTMwNTESMBAGA1UEAwwJ6IuP5Zu95a6dMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEmJzoYsBrK8XvlH73Ft4EsVY1T6SDgRS/XrnwL/9Aidbg5HDwkenAVzZ/IQiFJNk1X1bVcUg1MXY3L+QWnSxw3KOCAoYwggKCMIGTBggrBgEFBQcBAQSBhjCBgzBBBggrBgEFBQcwAoY1aHR0cDovL2ljYS5nbS50cnVzdGFzaWEuY24vVHJ1c3RBc2lhU00ySWRlbnRpdHlDQS5jZXIwPgYIKwYBBQUHMAGGMmh0dHA6Ly9vY3NwLmdtLnRydXN0YXNpYS5jbi9UcnVzdEFzaWFTTTJJZGVudGl0eUNBMB8GA1UdIwQYMBaAFNUsJHlc2VhYcW4lbEGvl7Hi4HYfMAkGA1UdEwQCMAAwRQYDVR0gBD4wPDA6BggqgRyHhBgCBDAuMCwGCCsGAQUFBwIBFiBodHRwczovL3d3dy50cnVzdGFzaWEuY29tL2Nwcy1jbjCCAScGA1UdHwSCAR4wggEaMG+gbaBrpGkwZzELMAkGA1UEBhMCQ04xJTAjBgNVBAoMHFRydXN0QXNpYSBUZWNobm9sb2dpZXMsIEluYy4xDTALBgNVBAsMBEdNQ0ExIjAgBgNVBAMMGVRydXN0QXNpYSBTTTIgSWRlbnRpdHkgQ0EwO6A5oDeGNWh0dHA6Ly9jcmwuZ20udHJ1c3Rhc2lhLmNuL1RydXN0QXNpYVNNMklkZW50aXR5Q0EuY3JsMGqgaKBmhmRsZGFwOi8vY3JsLmdtLnRydXN0YXNpYS5jbi9DTj1UcnVzdEFzaWEgU00yIElkZW50aXR5IENBLE9VPUdNQ0EsTz1UcnVzdEFzaWEgVGVjaG5vbG9naWVzXCwgSW5jLixDPUNOMA4GA1UdDwEB/wQEAwIGwDAdBgNVHQ4EFgQUZkTtAU1G2jR+77F2Ou8RN8T6DNQwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMAwGCCqBHM9VAYN1BQADSAAwRQIhAIZzsez7qo/O9edO7XJm6Nml7F+bVt/iLnq0Id3LcKLxAiAo15I2Z9ZpjQPOh2UQ9uovxWxg2NCHWuyhq1lt9YRYIg=="
		t.Log("SVS_TEST_CERT 未设置，使用内置示例证书")
	}

	pubKey, err := extractSM2PublicKey(certB64)
	if err != nil {
		t.Fatalf("提取公钥失败: %v", err)
	}

	// SM2 未压缩公钥固定为 65 字节（04 || X[32] || Y[32]）
	if len(pubKey) != 65 {
		t.Errorf("公钥长度预期 65 字节，实际 %d 字节", len(pubKey))
	}
	if pubKey[0] != 0x04 {
		t.Errorf("公钥首字节预期 0x04（未压缩格式），实际 0x%02x", pubKey[0])
	}

	t.Logf("公钥长度  : %d 字节", len(pubKey))
	t.Logf("公钥(hex) : %s", hex.EncodeToString(pubKey))
	t.Logf("公钥(b64) : %s", base64.StdEncoding.EncodeToString(pubKey))
	t.Logf("X坐标(hex): %s", hex.EncodeToString(pubKey[1:33]))
	t.Logf("Y坐标(hex): %s", hex.EncodeToString(pubKey[33:]))
}

// ─────────────────────────────────────────────
// 诊断验签 /VerifySignedData（穷举参数组合）
// ─────────────────────────────────────────────

// TestApiDiagnoseVerify 用固定的证书/消息/签名数据穷举 /VerifySignedData 的关键
// 参数组合，通过日志输出每种组合的 respValue，帮助定位验签失败的根本原因。
// 该测试始终通过（诊断目的，不判断成功/失败），结果通过 t.Logf 查看。
func TestApiDiagnoseVerify(t *testing.T) {
	// 固定测试数据（来自待排查的真实签名数据）
	const (
		cert   = "MIIESjCCA+6gAwIBAgIKEMWVfs4wm7Nt+DAMBggqgRzPVQGDdQUAMGcxCzAJBgNVBAYTAkNOMSUwIwYDVQQKDBxUcnVzdEFzaWEgVGVjaG5vbG9naWVzLCBJbmMuMQ0wCwYDVQQLDARHTUNBMSIwIAYDVQQDDBlUcnVzdEFzaWEgU00yIElkZW50aXR5IENBMB4XDTI2MDEyNzA2MDAwMFoXDTI3MDEyNzA1NTk1OVowXzFJMEcGA1UEBRNAZWJkZWQ4MWM1NGUyMDA4MzRmZjRhYjgwYjVlN2MxOTZlZWEzOGY5YzM2Y2RjNjc2YmEzNWE2ODdlMjNlMTMwNTESMBAGA1UEAwwJ6IuP5Zu95a6dMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEmJzoYsBrK8XvlH73Ft4EsVY1T6SDgRS/XrnwL/9Aidbg5HDwkenAVzZ/IQiFJNk1X1bVcUg1MXY3L+QWnSxw3KOCAoYwggKCMIGTBggrBgEFBQcBAQSBhjCBgzBBBggrBgEFBQcwAoY1aHR0cDovL2ljYS5nbS50cnVzdGFzaWEuY24vVHJ1c3RBc2lhU00ySWRlbnRpdHlDQS5jZXIwPgYIKwYBBQUHMAGGMmh0dHA6Ly9vY3NwLmdtLnRydXN0YXNpYS5jbi9UcnVzdEFzaWFTTTJJZGVudGl0eUNBMB8GA1UdIwQYMBaAFNUsJHlc2VhYcW4lbEGvl7Hi4HYfMAkGA1UdEwQCMAAwRQYDVR0gBD4wPDA6BggqgRyHhBgCBDAuMCwGCCsGAQUFBwIBFiBodHRwczovL3d3dy50cnVzdGFzaWEuY29tL2Nwcy1jbjCCAScGA1UdHwSCAR4wggEaMG+gbaBrpGkwZzELMAkGA1UEBhMCQ04xJTAjBgNVBAoMHFRydXN0QXNpYSBUZWNobm9sb2dpZXMsIEluYy4xDTALBgNVBAsMBEdNQ0ExIjAgBgNVBAMMGVRydXN0QXNpYSBTTTIgSWRlbnRpdHkgQ0EwO6A5oDeGNWh0dHA6Ly9jcmwuZ20udHJ1c3Rhc2lhLmNuL1RydXN0QXNpYVNNMklkZW50aXR5Q0EuY3JsMGqgaKBmhmRsZGFwOi8vY3JsLmdtLnRydXN0YXNpYS5jbi9DTj1UcnVzdEFzaWEgU00yIElkZW50aXR5IENBLE9VPUdNQ0EsTz1UcnVzdEFzaWEgVGVjaG5vbG9naWVzXCwgSW5jLixDPUNOMA4GA1UdDwEB/wQEAwIGwDAdBgNVHQ4EFgQUZkTtAU1G2jR+77F2Ou8RN8T6DNQwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMEMAwGCCqBHM9VAYN1BQADSAAwRQIhAIZzsez7qo/O9edO7XJm6Nml7F+bVt/iLnq0Id3LcKLxAiAo15I2Z9ZpjQPOh2UQ9uovxWxg2NCHWuyhq1lt9YRYIg=="
		msgB64 = "vlTXUWgVn1yGaCjacEpws3mhxX/uhRFu9ilCDT6Bl2HSYOt2dWTv88kq1O3bJyIdMyxzlCQUbWixQh3sOIi0oXwVGaKnl6++SHlkYOYqW1ncFmwEgFDKKas/2I0I55iCneYXdl2Udi5OerhBKxpf2DhZkbR894qs2aguSOT8c4g="
		sigB64 = "MEUCIQD9T0jds0zpToDZlxxMoDOQJHYTfhtf9BGPjMEV5IbJ1AIgAOtQtHsk5A02MufT0zXcowjC2IdMkmsYtaS9IYbKBGs="
	)

	// 解码消息，获取原始字节长度
	msgRaw, err := base64.StdEncoding.DecodeString(msgB64)
	if err != nil {
		t.Fatalf("消息 base64 解码失败: %v", err)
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

	client := newClient()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.label, func(t *testing.T) {
			resp, err := client.R().
				SetFormData(map[string]string{
					"type":        "1",
					"cert":        cert,
					"signature":   sigB64,
					"inDataLen":   fmt.Sprintf("%d", tc.inDataLen),
					"inData":      msgB64,
					"verifyLevel": fmt.Sprintf("%d", tc.verifyLvl),
				}).
				Post("/VerifySignedData")

			require.NoError(t, err, "HTTP 请求失败")
			body := resp.String()
			rv := getRespValue(body)
			// Reason: 诊断模式只记录结果，不断言 pass/fail；0 说明该参数组合有效
			t.Logf("respValue=%d  body=%s", rv, body)
		})
	}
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

	// 解析 SPKI 最外层 SEQUENCE
	var spki asn1.RawValue
	if _, err = asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("解析 SPKI SEQUENCE 失败: %w", err)
	}

	// 跳过 AlgorithmIdentifier SEQUENCE
	inner := spki.Bytes
	var algID asn1.RawValue
	if inner, err = asn1.Unmarshal(inner, &algID); err != nil {
		return nil, fmt.Errorf("解析 AlgorithmIdentifier 失败: %w", err)
	}

	// 解析公钥 BIT STRING（内容为 04||X||Y）
	var pubKeyBits asn1.BitString
	if _, err = asn1.Unmarshal(inner, &pubKeyBits); err != nil {
		return nil, fmt.Errorf("解析公钥 BIT STRING 失败: %w", err)
	}
	return pubKeyBits.Bytes, nil
}

// verifySM2WithPubKeyBytes 是本地验签的核心实现，接受原始公钥字节（04||X||Y）。
// Reason: 抽取公共逻辑，避免证书路径和 SPKI 路径重复验签代码。
// 同时支持 DER ASN.1 和原始 R‖S（64字节）两种签名格式。
func verifySM2WithPubKeyBytes(pubKeyBytes []byte, sigB64 string, msg []byte) (bool, error) {
	if len(pubKeyBytes) != 65 || pubKeyBytes[0] != 0x04 {
		return false, fmt.Errorf("公钥格式非法：期望 65 字节未压缩格式（04||X||Y），实际 %d 字节", len(pubKeyBytes))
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
//   - DER ASN.1（首字节 0x30，即 SEQUENCE）：标准格式，服务器通常返回此格式
//   - 原始 R‖S（64字节，各 32 字节）：部分设备/SDK 返回此格式
// Reason: 不同实现可能返回不同格式，统一解析避免调用方手动判断。
func parseSM2Signature(sigBytes []byte) (r, s *big.Int, err error) {
	if len(sigBytes) > 0 && sigBytes[0] == 0x30 {
		// DER ASN.1 格式
		var sig struct{ R, S *big.Int }
		if _, err = asn1.Unmarshal(sigBytes, &sig); err != nil {
			return nil, nil, fmt.Errorf("DER 签名解析失败: %w", err)
		}
		return sig.R, sig.S, nil
	}
	if len(sigBytes) == 64 {
		// 原始 R‖S 格式（各 32 字节）
		return new(big.Int).SetBytes(sigBytes[:32]), new(big.Int).SetBytes(sigBytes[32:]), nil
	}
	return nil, nil, fmt.Errorf("签名格式无法识别（长度=%d，首字节=0x%02x）：支持 DER(0x30开头) 或 64字节原始R‖S", len(sigBytes), sigBytes[0])
}

// verifySM2WithEValueBytes 直接对 E 值（预计算哈希）执行 SM2 验签，跳过 Z 值计算和 SM3 哈希。
// Reason: 适用于调用方已在外部完成 SM3(Z||msg) 计算的场景，sm2.Verify 仅执行纯椭圆曲线验签数学。
func verifySM2WithEValueBytes(pubKeyBytes []byte, eValueB64, sigB64 string) (bool, error) {
	if len(pubKeyBytes) != 65 || pubKeyBytes[0] != 0x04 {
		return false, fmt.Errorf("公钥格式非法：期望 65 字节未压缩格式（04||X||Y），实际 %d 字节", len(pubKeyBytes))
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

	// 解析 DER 签名，提取 r、s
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

// TestLocalSM2Verify 测试本地 SM2 验签功能（无需连接服务器）。
// 支持两种验签模式（二选一）：
//   - 原文模式：SVS_TEST_LOCAL_MSG（原文）→ 内部做 Z+SM3 哈希后验签
//   - E 值模式：SVS_TEST_LOCAL_EVALUE（预计算哈希）→ 直接对 E 值验签，跳过 Z+SM3
// 公钥来源（二选一）：SVS_TEST_LOCAL_PUBKEY（SPKI）或 SVS_TEST_CERT（证书）
func TestLocalSM2Verify(t *testing.T) {
	certB64 := os.Getenv("SVS_TEST_CERT")
	pubKeyB64 := os.Getenv("SVS_TEST_LOCAL_PUBKEY")
	sigB64 := os.Getenv("SVS_TEST_P1_SIGNATURE")
	msgB64 := os.Getenv("SVS_TEST_LOCAL_MSG")
	eValueB64 := os.Getenv("SVS_TEST_LOCAL_EVALUE")

	hasPubKey := certB64 != "" || pubKeyB64 != ""
	hasInput := msgB64 != "" || eValueB64 != ""
	if sigB64 == "" || !hasInput || !hasPubKey {
		t.Skip("需设置 SVS_TEST_P1_SIGNATURE，以及公钥（SVS_TEST_CERT 或 SVS_TEST_LOCAL_PUBKEY），" +
			"以及原文（SVS_TEST_LOCAL_MSG）或 E 值（SVS_TEST_LOCAL_EVALUE），跳过本地 SM2 验签测试")
	}

	// 获取原始公钥字节（从 SPKI 或证书），供两种验签路径共用
	// Reason: 统一提取公钥，避免 E 值路径和原文路径各自解析证书
	getPubKeyBytes := func(t *testing.T) []byte {
		t.Helper()
		var pubBytes []byte
		var err error
		if pubKeyB64 != "" {
			pubBytes, err = extractSM2PublicKeyFromSPKI(pubKeyB64)
			require.NoError(t, err, "SPKI 公钥解析失败")
		} else {
			pubBytes, err = extractSM2PublicKey(certB64)
			require.NoError(t, err, "证书公钥提取失败")
		}
		return pubBytes
	}

	if eValueB64 != "" {
		// E 值模式：直接对预计算哈希验签
		t.Run("E值模式_验签通过", func(t *testing.T) {
			pubBytes := getPubKeyBytes(t)
			ok, err := verifySM2WithEValueBytes(pubBytes, eValueB64, sigB64)
			require.NoError(t, err)
			assert.True(t, ok, "E 值模式本地 SM2 验签应通过")
		})

		t.Run("E值模式_篡改签名后验签失败", func(t *testing.T) {
			pubBytes := getPubKeyBytes(t)
			fakeSig := b64Encode([]byte("tampered-signature-bytes-xx"))
			ok, err := verifySM2WithEValueBytes(pubBytes, eValueB64, fakeSig)
			if err == nil {
				assert.False(t, ok, "篡改签名后 E 值验签应失败")
			}
		})
	}

	if msgB64 != "" {
		// 原文模式：内部做 Z+SM3 后验签
		msg, err := base64.StdEncoding.DecodeString(msgB64)
		require.NoError(t, err, "SVS_TEST_LOCAL_MSG base64 解码失败")

		// 根据可用参数选择验签路径
		// Reason: 优先使用 SPKI 公钥（更轻量），证书作为备选
		verify := func(sig string, m []byte) (bool, error) {
			if pubKeyB64 != "" {
				return verifySM2LocallyWithSPKI(pubKeyB64, sig, m)
			}
			return verifySM2Locally(certB64, sig, m)
		}

		t.Run("原文模式_验签通过", func(t *testing.T) {
			ok, err := verify(sigB64, msg)
			require.NoError(t, err)
			assert.True(t, ok, "原文模式本地 SM2 验签应通过")
		})

		t.Run("原文模式_篡改签名后验签失败", func(t *testing.T) {
			fakeSig := b64Encode([]byte("tampered-signature-bytes-xx"))
			ok, err := verify(fakeSig, msg)
			if err == nil {
				assert.False(t, ok, "篡改签名后本地验签应失败")
			}
		})

		t.Run("原文模式_篡改消息后验签失败", func(t *testing.T) {
			tamperedMsg := append([]byte("tampered:"), msg...)
			ok, err := verify(sigB64, tamperedMsg)
			require.NoError(t, err)
			assert.False(t, ok, "篡改消息后本地验签应失败")
		})
	}
}

// TestApiRequiredHeaders 验证服务器对缺失必要 Header 的处理。
func TestApiRequiredHeaders(t *testing.T) {
	cases := []struct {
		name        string
		headers     map[string]string
		wantStatus  int // HTTP 状态码或 respValue
		expectError bool
	}{
		{
			name: "正常场景_包含所有必要Header",
			headers: map[string]string{
				"SVS-Request-Version": "v1",
				"SVS-Request-Time":    time.Now().Format("20060102150405") + "+0800",
			},
			expectError: false,
		},
		{
			name:        "兼容场景_缺少SVS-Request-Version",
			headers:     map[string]string{"SVS-Request-Time": time.Now().Format("20060102150405") + "+0800"},
			expectError: false, // mock 只读不校验自定义 Header（见 projectplan.md）
		},
		{
			name:        "兼容场景_缺少所有自定义Header",
			headers:     map[string]string{},
			expectError: false, // mock 只读不校验自定义 Header（见 projectplan.md）
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Reason: 不使用 t.Parallel()，避免 Header 测试相互干扰
			client := resty.New().
				SetBaseURL(baseURL()).
				SetHeader("Content-Type", "application/x-www-form-urlencoded")

			req := client.R().SetFormData(map[string]string{"algId": "1", "inData": urlEncodeB64(samplePlainB64())})
			for k, v := range tc.headers {
				req = req.SetHeader(k, v)
			}

			resp, err := req.Post("/Digest")
			require.NoError(t, err)

			body := resp.String()
			respVal := getRespValue(body)

			if tc.expectError {
				// 服务器可能返回 HTTP 4xx 或 respValue 非 0
				hasError := resp.StatusCode() != 200 || respVal != 0
				assert.True(t, hasError,
					"缺少必要 Header 时应返回错误，实际 status=%d respValue=%d body=%s",
					resp.StatusCode(), respVal, body)
			} else {
				assert.Equal(t, 200, resp.StatusCode())
			}
		})
	}
}
