// Package awsenv は、aws を起動する運用機構が、profile を迂回する資格情報の指定を環境に見つけるための一覧を持ちます。
//
// 資格情報を変える環境変数は make が `tf-local env-unset` で外します（ADR-0702 決定26）。ここは、外されないまま
// 起動されたときに aws を起動せずに止めるための、運用機構の側の二重の確かめです。
package awsenv

import (
	"slices"
	"strings"
)

// StaticCredentials は、AWS_PROFILE より優先されるか、profile の読み先を変える環境変数です。
var StaticCredentials = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
}

// Found は、StaticCredentials のうち getenv が空でない値を返すものを、一覧の順で返します。
func Found(getenv func(string) string) []string {
	var found []string

	for _, k := range StaticCredentials {
		if getenv(k) != "" {
			found = append(found, k)
		}
	}

	return found
}

// UnsetPrefixes と UnsetNames は、運用機構が子の道具へ渡す環境から外す変数です。資格情報・引数・入力・対象の state・provider を
// 変える変数と、資格情報を含みうる trace を出す変数と、CI の job の OIDC token を新たに要求できる変数。
// TF_PLUGIN_CACHE_DIR は lock の hash で検証されるので残す。
var (
	UnsetPrefixes = []string{"AWS_", "TF_CLI_ARGS", "TF_VAR_", "TF_LOG"}
	UnsetNames    = []string{"TF_WORKSPACE", "TF_DATA_DIR", "TF_CLI_CONFIG_FILE", "TF_REATTACH_PROVIDERS",
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"}
)

// Unset は、環境変数 name を子の道具へ渡す環境から外すかを返します。
func Unset(name string) bool {
	return slices.Contains(UnsetNames, name) || slices.ContainsFunc(UnsetPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// Without は、`名前=値` の並び environ から、Unset が外す変数を除いた並びを、元の順で返します。
func Without(environ []string) []string {
	env := make([]string, 0, len(environ))

	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !Unset(name) {
			env = append(env, kv)
		}
	}

	return env
}
