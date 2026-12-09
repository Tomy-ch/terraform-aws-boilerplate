package awsenv

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFound(t *testing.T) {
	t.Parallel()

	// 一覧から名前が消えたことを落とすため、期待の一覧は StaticCredentials から作らない。
	want := []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
	}

	for _, k := range want {
		t.Run(k+" が在れば見つける", func(t *testing.T) {
			t.Parallel()

			got := Found(func(name string) string {
				if name == k {
					return "x"
				}

				return ""
			})
			assert.Equal(t, []string{k}, got)
		})
	}

	t.Run("すべて在れば、一覧の順ですべてを返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, want, Found(func(string) string { return "x" }))
	})

	t.Run("AWS_PROFILE だけなら何も見つけない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, Found(func(name string) string {
			if name == "AWS_PROFILE" {
				return "p"
			}

			return ""
		}))
	})

	t.Run("空の値は在るとみなさない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, Found(func(string) string { return "" }))
	})
}

func TestUnset(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"AWS_PROFILE": true, "TF_VAR_x": true, "TF_CLI_ARGS_plan": true, "TF_LOG_PATH": true, "TF_DATA_DIR": true,
		"ACTIONS_ID_TOKEN_REQUEST_URL": true, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": true,
		"HOME": false, "TF_PLUGIN_CACHE_DIR": false, "ACTIONS_ID_TOKEN_REQUEST_URLX": false, "XAWS_PROFILE": false,
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, Unset(name))
		})
	}
}

func TestWithout(t *testing.T) {
	t.Parallel()

	t.Run("外す変数を除き、残りを元の順で返す", func(t *testing.T) {
		t.Parallel()

		got := Without([]string{"PATH=/bin", "AWS_ACCESS_KEY_ID=x", "HOME=/h", "TF_VAR_a=1", "GITHUB_RUN_ID=9", "AWS_PROFILE=p"})
		assert.Equal(t, []string{"PATH=/bin", "HOME=/h", "GITHUB_RUN_ID=9"}, got)
	})

	t.Run("値に = を含む変数は名前で判定する", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"X=AWS_PROFILE=p"}, Without([]string{"X=AWS_PROFILE=p", "AWS_REGION=a=b"}))
	})

	t.Run("空の並びは空で返す", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, Without(nil))
	})
}
