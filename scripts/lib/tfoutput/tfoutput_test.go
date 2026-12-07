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
