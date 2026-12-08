package tfoutput

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
)

func TestBucketKinds(t *testing.T) {
	t.Parallel()

	t.Run("state・plan の出力・apply の出力の順に返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"tfstate", "tfplan", "tfapply"}, BucketKinds())
	})

	t.Run("返した列を書き換えても、次の呼び出しに残らない", func(t *testing.T) {
		t.Parallel()

		got := BucketKinds()
		got[0] = "x"
		assert.Equal(t, "tfstate", BucketKinds()[0])
	})

	t.Run("写しと正本のずれ: どの種類も usecases/state-backend の名前の規則に在る", func(t *testing.T) {
		t.Parallel()

		src, err := os.ReadFile(filepath.Join("..", "..", "..", "usecases", "state-backend", "main.tf"))
		require.NoError(t, err)
		require.NotEmpty(t, BucketKinds())

		for _, kind := range BucketKinds() {
			assert.Contains(t, string(src), "${var.project}-${var.env}-"+kind, kind)
		}
	})
}

func TestBucketName(t *testing.T) {
	t.Parallel()

	t.Run("project・env・種類・アカウント・region を、modules/s3 の接尾辞の形でつなぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "tabp-admin-tfstate-123456789012-ap-northeast-1-an", BucketName("tabp", "admin", BucketState, "123456789012", "ap-northeast-1"))
	})

	t.Run("ハイフンでつないだ env と、ほかの種類も同じ形に入る", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "tabp-log-archive-tfapply-123456789012-us-east-1-an", BucketName("tabp", "log-archive", BucketApply, "123456789012", "us-east-1"))
	})
}

func TestObjectName(t *testing.T) {
	t.Parallel()

	t.Run("run・attempt・root を - でつなぎ、.txt を付ける", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "200-1-dev-identity.txt", ObjectName("200", "1", "dev-identity"))
	})

	t.Run("組んだ名前は、その env と root の object として読める", func(t *testing.T) {
		t.Parallel()
		assert.True(t, IsObjectOf("pr/8/"+ObjectName("200", "1", "log-archive-workload"), "log-archive", cientry.RootWorkload))
	})
}

func TestValidCounter(t *testing.T) {
	t.Parallel()

	t.Run("0 で始まらない、20桁までの数字を受ける", func(t *testing.T) {
		t.Parallel()

		for _, s := range []string{"1", "9", "10", "12345678901234567890"} {
			assert.True(t, ValidCounter(s), s)
		}
	})

	t.Run("空・0 で始まる・21桁・数字でない字は受けない", func(t *testing.T) {
		t.Parallel()

		for _, s := range []string{"", "0", "01", "123456789012345678901", "1a", "-1", "1 ", "１"} {
			assert.False(t, ValidCounter(s), s)
		}
	})
}

func TestIsObjectOf(t *testing.T) {
	t.Parallel()

	t.Run("接頭辞の深さによらず、最後の段だけを見る", func(t *testing.T) {
		t.Parallel()

		for _, key := range []string{"apply/5-1-dev-identity.txt", "pr/8/5-1-dev-identity.txt", "branch/release/v1/5-1-dev-identity.txt", "5-1-dev-identity.txt"} {
			assert.True(t, IsObjectOf(key, "dev", cientry.RootIdentity), key)
		}
	})

	for name, key := range map[string]string{
		"番号でない頭":            "apply/manual-dev-identity.txt",
		"頭が無い":              "apply/-dev-identity.txt",
		"番号が1つ":             "apply/1-dev-identity.txt",
		"番号が3つ":             "apply/1-1-1-dev-identity.txt",
		"run が数字でない":        "apply/a-1-dev-identity.txt",
		"attempt に字が続く":     "apply/1-1x-dev-identity.txt",
		"別の env":            "apply/1-1-stg-identity.txt",
		"別の root":           "apply/1-1-dev-workload.txt",
		"拡張子が違う":            "apply/1-1-dev-identity.json",
		"下にもう1段在る":          "apply/1-1-dev-identity.txt/x",
		"env の名前で終わる別の env": "apply/1-1-predev-identity.txt",
		"/ で終わる":            "apply/5-1-dev-identity.txt/",
		"run が 0 で始まる":      "apply/05-1-dev-identity.txt",
		"attempt が 0":       "apply/5-0-dev-identity.txt",
		"run が21桁":          "apply/123456789012345678901-1-dev-identity.txt",
		"空":                 "",
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()
			assert.False(t, IsObjectOf(key, "dev", cientry.RootIdentity), key)
		})
	}
}

func TestLocationOf(t *testing.T) {
	t.Parallel()

	placed := map[string]struct {
		kind string
		root cientry.Root
		want Location
	}{
		"plan の identity は plan の出力の pr/":        {cientry.Plan, cientry.RootIdentity, Location{"tfplan", "pr/"}},
		"plan の workload も plan の出力の pr/":        {cientry.Plan, cientry.RootWorkload, Location{"tfplan", "pr/"}},
		"drift の identity は plan の出力の branch/":   {cientry.Drift, cientry.RootIdentity, Location{"tfplan", "branch/"}},
		"drift の workload も plan の出力の branch/":   {cientry.Drift, cientry.RootWorkload, Location{"tfplan", "branch/"}},
		"apply の identity は plan の出力の apply/":    {cientry.Apply, cientry.RootIdentity, Location{"tfplan", "apply/"}},
		"apply の workload だけが apply の出力の apply/": {cientry.Apply, cientry.RootWorkload, Location{"tfapply", "apply/"}},
	}

	for name, tc := range placed {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := LocationOf(tc.kind, tc.root)
			require.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("全文を置かない種別には false", func(t *testing.T) {
		t.Parallel()

		for _, kind := range []string{cientry.Unlock, cientry.Hold, cientry.Test, cientry.Cleanup, "", "nope"} {
			got, ok := LocationOf(kind, cientry.RootIdentity)
			assert.False(t, ok, kind)
			assert.Equal(t, Location{}, got, kind)
		}
	})

	t.Run("知らない root の種類には false", func(t *testing.T) {
		t.Parallel()

		for _, root := range []cientry.Root{"", "usecase"} {
			_, ok := LocationOf(cientry.Apply, root)
			assert.False(t, ok, string(root))
		}
	})

	t.Run("写しと正本のずれ: key の接頭辞はどれも、usecases/state-backend が書き手に割り当てる接頭辞に在る", func(t *testing.T) {
		t.Parallel()

		src, err := os.ReadFile(filepath.Join("..", "..", "..", "usecases", "state-backend", "main.tf"))
		require.NoError(t, err)

		for _, prefix := range []string{PrefixPR, PrefixBranch, PrefixApply} {
			assert.Contains(t, string(src), `key_prefix = "`+prefix+`"`, prefix)
		}
	})

	t.Run("登録簿の種別のうち、置く先を持つのは plan・drift・apply だけ", func(t *testing.T) {
		t.Parallel()

		var placed []string

		for _, k := range cientry.Kinds() {
			if _, ok := LocationOf(k.Name, cientry.RootWorkload); ok {
				placed = append(placed, k.Name)
			}
		}

		assert.ElementsMatch(t, []string{cientry.Plan, cientry.Drift, cientry.Apply}, placed)
	})
}
