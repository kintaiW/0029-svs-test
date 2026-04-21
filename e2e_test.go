// e2e_test.go
// 全链路正确性测试：依次调用所有接口，每个步骤的输出作为下一步的输入。
// 所需环境变量：
//   必填: SVS_BASE_URL, SVS_KEY_INDEX, SVS_KEY_VALUE, SVS_TEST_IDENTIFICATION
//   可选: SVS_TEST_CERT_ID（数字信封测试用）
package svs_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApiE2ECorrectness(t *testing.T) {
	identification := os.Getenv("SVS_TEST_IDENTIFICATION")
	if identification == "" {
		t.Skip("SVS_TEST_IDENTIFICATION 未设置，跳过 E2E 全链路测试")
	}
	if keyValue() == "" {
		t.Skip("SVS_KEY_VALUE 未设置，跳过 E2E 全链路测试")
	}

	const (
		SGD_SM3          = 1
		SGD_SM3_SM2      = 0x00020201
		SGD_CERT_SUBJECT = 0x00000007
	)

	client := newClient()
	plainData := []byte("e2e correctness test data")
	inDataEncoded := urlEncodeB64(b64Encode(plainData))

	// 用于在各步骤间传递数据的本地状态
	// Reason: 不用 os.Setenv，避免并发污染；各子测试顺序执行（无 t.Parallel）
	state := struct {
		cert          string
		p1Signature   string
		p7SignedMsg   string
		envelopedData string
	}{}

	t.Log("═══════════════ E2E 全链路正确性测试开始 ═══════════════")

	// ── Step 1: 导出证书 ──────────────────────────────────────
	t.Run("Step1_ExportCert", func(t *testing.T) {
		resp, err := client.R().
			SetFormData(map[string]string{
				"identification": urlEncodeB64(identification),
			}).
			Post("/ExportCert")
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode())

		body := resp.String()
		require.Equal(t, 0, getRespValue(body), "ExportCert 失败，body: %s", body)

		state.cert = parseFormResp(body).Get("cert")
		require.NotEmpty(t, state.cert, "cert 字段不应为空")
		t.Logf("[OK] cert 长度=%d", len(state.cert))
	})

	// ── Step 2: 验证证书有效性 ────────────────────────────────
	t.Run("Step2_ValidateCert", func(t *testing.T) {
		require.NotEmpty(t, state.cert, "Step1 未获取到证书，跳过")

		resp, err := client.R().
			SetFormData(map[string]string{
				"ocsp": "FALSE",
				"cert": urlEncodeB64(state.cert),
			}).
			Post("/ValidateCert")
		require.NoError(t, err)

		body := resp.String()
		assert.Equal(t, 0, getRespValue(body), "ValidateCert 失败，body: %s", body)

		var certState int
		fmt.Sscanf(parseFormResp(body).Get("state"), "%d", &certState)
		assert.Equal(t, 0, certState, "证书状态应为 0（正常），实际=%d", certState)
		t.Logf("[OK] 证书状态=%d（0=正常）", certState)
	})

	// ── Step 3: 解析证书 ──────────────────────────────────────
	t.Run("Step3_ParseCert", func(t *testing.T) {
		require.NotEmpty(t, state.cert, "Step1 未获取到证书，跳过")

		resp, err := client.R().
			SetFormData(map[string]string{
				"infoType": fmt.Sprintf("%d", SGD_CERT_SUBJECT),
				"cert":     urlEncodeB64(state.cert),
			}).
			Post("/ParseCert")
		require.NoError(t, err)

		body := resp.String()
		assert.Equal(t, 0, getRespValue(body), "ParseCert 失败，body: %s", body)
		assert.NotEmpty(t, parseFormResp(body).Get("info"), "info 字段不应为空")
		t.Log("[OK] 证书解析成功")
	})

	// ── Step 4: 摘要计算 ──────────────────────────────────────
	t.Run("Step4_Digest", func(t *testing.T) {
		resp, err := client.R().
			SetFormData(map[string]string{
				"algId":  fmt.Sprintf("%d", SGD_SM3),
				"inData": inDataEncoded,
			}).
			Post("/Digest")
		require.NoError(t, err)

		body := resp.String()
		assert.Equal(t, 0, getRespValue(body), "Digest 失败，body: %s", body)
		assert.NotEmpty(t, parseFormResp(body).Get("digest"), "digest 不应为空")
		t.Log("[OK] SM3 摘要计算成功")
	})

	// ── Step 5: P1 签名 ───────────────────────────────────────
	t.Run("Step5_SignData", func(t *testing.T) {
		resp, err := client.R().
			SetFormData(map[string]string{
				"signMethod": fmt.Sprintf("%d", SGD_SM3_SM2),
				"keyIndex":   keyIndex(),
				"keyValue":   keyValue(),
				"inDataLen":  fmt.Sprintf("%d", len(plainData)),
				"inData":     inDataEncoded,
			}).
			Post("/SignData")
		require.NoError(t, err)

		body := resp.String()
		require.Equal(t, 0, getRespValue(body), "SignData 失败，body: %s", body)

		state.p1Signature = parseFormResp(body).Get("signature")
		require.NotEmpty(t, state.p1Signature, "signature 不应为空")
		t.Logf("[OK] P1 签名成功，signature 长度=%d", len(state.p1Signature))
	})

	// ── Step 6: P1 验签 ───────────────────────────────────────
	t.Run("Step6_VerifySignedData", func(t *testing.T) {
		require.NotEmpty(t, state.cert, "缺少证书")
		require.NotEmpty(t, state.p1Signature, "Step5 未获取到签名值")

		resp, err := client.R().
			SetFormData(map[string]string{
				"type":        "1",
				"cert":        urlEncodeB64(state.cert),
				"signature":   urlEncodeB64(state.p1Signature),
				"inDataLen":   fmt.Sprintf("%d", len(plainData)),
				"inData":      inDataEncoded,
				"verifyLevel": "1",
			}).
			Post("/VerifySignedData")
		require.NoError(t, err)

		body := resp.String()
		assert.Equal(t, 0, getRespValue(body), "VerifySignedData 失败，body: %s", body)
		t.Log("[OK] P1 验签成功")
	})

	// ── Step 7: PKCS7 签名 ────────────────────────────────────
	t.Run("Step7_SignMessage", func(t *testing.T) {
		resp, err := client.R().
			SetFormData(map[string]string{
				"signMethod":               fmt.Sprintf("%d", SGD_SM3_SM2),
				"keyIndex":                 keyIndex(),
				"keyValue":                 keyValue(),
				"inDataLen":                fmt.Sprintf("%d", len(plainData)),
				"inData":                   inDataEncoded,
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			}).
			Post("/SignMessage")
		require.NoError(t, err)

		body := resp.String()
		require.Equal(t, 0, getRespValue(body), "SignMessage 失败，body: %s", body)

		state.p7SignedMsg = parseFormResp(body).Get("signedMessage")
		require.NotEmpty(t, state.p7SignedMsg, "signedMessage 不应为空")
		t.Logf("[OK] PKCS7 签名成功，signedMessage 长度=%d", len(state.p7SignedMsg))
	})

	// ── Step 8: PKCS7 验签 ────────────────────────────────────
	t.Run("Step8_VerifySignedMessage", func(t *testing.T) {
		require.NotEmpty(t, state.p7SignedMsg, "Step7 未获取到 PKCS7 签名值")

		resp, err := client.R().
			SetFormData(map[string]string{
				"inDataLen":                fmt.Sprintf("%d", len(plainData)),
				"inData":                   inDataEncoded,
				"signedMessage":            urlEncodeB64(state.p7SignedMsg),
				"hashFlag":                 "FALSE",
				"originalText":             "FALSE",
				"certificateChain":         "FALSE",
				"crl":                      "FALSE",
				"authenticationAttributes": "FALSE",
			}).
			Post("/VerifySignedMessage")
		require.NoError(t, err)

		body := resp.String()
		assert.Equal(t, 0, getRespValue(body), "VerifySignedMessage 失败，body: %s", body)
		t.Log("[OK] PKCS7 验签成功")
	})

	// ── Step 9 & 10: 数字信封加解密（可选）──────────────────
	certID := os.Getenv("SVS_TEST_CERT_ID")
	if certID == "" {
		t.Log("[SKIP] SVS_TEST_CERT_ID 未设置，跳过数字信封测试")
	} else {
		t.Run("Step9_EnvelopeEnc", func(t *testing.T) {
			resp, err := client.R().
				SetFormData(map[string]string{
					"certID": urlEncodeB64(certID),
					"data":   inDataEncoded,
				}).
				Post("/envelopeEnc")
			require.NoError(t, err)

			body := resp.String()
			require.Equal(t, 0, getRespValue(body), "envelopeEnc 失败，body: %s", body)

			state.envelopedData = parseFormResp(body).Get("envelopedData")
			require.NotEmpty(t, state.envelopedData, "envelopedData 不应为空")
			t.Logf("[OK] 数字信封加密成功，密文长度=%d", len(state.envelopedData))
		})

		t.Run("Step10_EnvelopeDec", func(t *testing.T) {
			require.NotEmpty(t, state.envelopedData, "Step9 未获取到密文")

			resp, err := client.R().
				SetFormData(map[string]string{
					"certID":        urlEncodeB64(certID),
					"envelopedData": urlEncodeB64(state.envelopedData),
				}).
				Post("/envelopeDec")
			require.NoError(t, err)

			body := resp.String()
			assert.Equal(t, 0, getRespValue(body), "envelopeDec 失败，body: %s", body)
			assert.NotEmpty(t, parseFormResp(body).Get("data"), "解密结果 data 不应为空")
			t.Log("[OK] 数字信封解密成功")
		})
	}

	t.Log("═══════════════ E2E 全链路正确性测试结束 ═══════════════")
}
