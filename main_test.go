package svs_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/joho/godotenv"
)

// TestMain 是 Go 测试框架的入口钩子，在所有测试函数执行前运行。
// 加载顺序：
//  1. 读取 .env 文件（若存在），将其中的 KEY=VALUE 写入环境变量
//  2. 已存在的系统环境变量不会被 .env 文件覆盖（godotenv 默认行为）
//  3. 若 .env 文件不存在，静默跳过，完全依赖系统环境变量
func TestMain(m *testing.M) {
	loadEnvFile()
	os.Exit(m.Run())
}

// loadEnvFile 尝试从以下路径（按优先级）加载配置文件：
//  1. 环境变量 SVS_ENV_FILE 指定的路径
//  2. 当前目录下的 .env 文件
func loadEnvFile() {
	// 优先使用 SVS_ENV_FILE 环境变量指定的配置文件路径
	envFile := os.Getenv("SVS_ENV_FILE")
	if envFile == "" {
		envFile = ".env" // 默认路径
	}

	// Reason: 使用 Load 而非 Overload，保证系统已有的环境变量优先级更高
	err := godotenv.Load(envFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("[svs-test] 未找到配置文件 %q，使用系统环境变量\n", envFile)
		} else {
			fmt.Printf("[svs-test] 配置文件 %q 加载失败: %v\n", envFile, err)
		}
		return
	}
	fmt.Printf("[svs-test] 已加载配置文件: %s\n", envFile)
}
