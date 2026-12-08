package replica

import (
	"regexp"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKinds(t *testing.T) {
	t.Parallel()

	t.Run("公開の行に並べる順で9種類を返す", func(t *testing.T) {
		t.Parallel()

		var names []string
		for _, k := range Kinds() {
			names = append(names, k.Name)
		}

		assert.Equal(t, []string{
			"s3-bucket", "kms-key", "kms-alias", "iam-role",
			"log-group", "log-delivery-source", "log-delivery-destination", "metric-alarm", "cloudtrail-trail",
		}, names)
	})

	t.Run("空の一覧を受ける種類は、消し方に none だけを持つ（掃除の照合は正の対照を持たない）", func(t *testing.T) {
		t.Parallel()

		var emptyOK []string

		for _, k := range Kinds() {
			if k.EmptyOK {
				emptyOK = append(emptyOK, k.Name)

				assert.Equal(t, []string{DeleteNone}, k.Deletes, k.Name)
				assert.Equal(t, ByName, k.Identity, k.Name)
			}
		}

		assert.Equal(t, []string{"log-group", "log-delivery-source", "log-delivery-destination", "metric-alarm", "cloudtrail-trail"}, emptyOK)
	})

	t.Run("AccountRegionToken を書けるのは alarm だけ", func(t *testing.T) {
		t.Parallel()

		var token []string

		for _, k := range Kinds() {
			if k.Token {
				token = append(token, k.Name)
			}
		}

		assert.Equal(t, []string{"metric-alarm"}, token)
	})

	t.Run("どの行も、見分け方と消し方を持つ", func(t *testing.T) {
		t.Parallel()

		for _, k := range Kinds() {
			assert.NotZero(t, k.Identity, k.Name)
			assert.NotEmpty(t, k.Deletes, k.Name)
			assert.Equal(t, k.Identity == ByName, k.form != nil, k.Name)
		}
	})

	t.Run("公開の語は publicdiag の resource の欄が伏せない", func(t *testing.T) {
		t.Parallel()

		for _, k := range Kinds() {
			_, masked := publicdiag.Format(publicdiag.Field{Name: "resource", Value: k.Name})
			assert.Zero(t, masked, k.Name)
		}
	})

	t.Run("返した表を書き換えても正本は変わらない", func(t *testing.T) {
		t.Parallel()

		got := Kinds()
		got[0].Name = "x"
		got[1].Deletes[0] = "x"

		assert.Equal(t, "s3-bucket", Kinds()[0].Name)
		assert.Equal(t, []string{DeleteSchedule, DeleteNone}, Kinds()[1].Deletes)

		k, _ := LookupKind("kms-key")
		k.Deletes[0] = "x"

		again, _ := LookupKind("kms-key")
		assert.Equal(t, []string{DeleteSchedule, DeleteNone}, again.Deletes)
	})
}

func TestLookupKind(t *testing.T) {
	t.Parallel()

	t.Run("表に在る語はその行を返す", func(t *testing.T) {
		t.Parallel()

		k, ok := LookupKind("kms-key")
		require.True(t, ok)
		assert.Equal(t, ByKey, k.Identity)
		assert.Equal(t, []string{DeleteSchedule, DeleteNone}, k.Deletes)
	})

	t.Run("表に無い語は false", func(t *testing.T) {
		t.Parallel()

		_, ok := LookupKind("ecr-repository")
		assert.False(t, ok)
	})
}

func TestKind_Form(t *testing.T) {
	t.Parallel()

	const project = `itsb[0-9a-z]{2,12}`

	form := func(t *testing.T, kind string, names ...string) func(string) bool {
		t.Helper()

		k, ok := LookupKind(kind)
		require.True(t, ok)

		re := k.Form(project, names, "ap-northeast-1")
		require.NotNil(t, re)

		return re.MatchString
	}

	t.Run("Bucket は project・後ろ・12桁・region・an の形だけを受ける", func(t *testing.T) {
		t.Parallel()

		match := form(t, "s3-bucket", "sandbox-tfstate", "sandbox-tfplan")

		assert.True(t, match("itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an"))
		assert.True(t, match("itsbabc1-sandbox-tfplan-111111111111-ap-northeast-1-an"))
		assert.False(t, match("itsbabc1-sandbox-tfapply-111111111111-ap-northeast-1-an"), "宣言に無い後ろ")
		assert.False(t, match("itsbabc1-sandbox-tfstate-11111111111-ap-northeast-1-an"), "11桁")
		assert.False(t, match("itsbabc1-sandbox-tfstate-1111111111111-ap-northeast-1-an"), "13桁")
		assert.False(t, match("itsbabc1-sandbox-tfstate-111111111111-us-east-1-an"), "別の region")
		assert.False(t, match("itsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-anx"), "後ろに続く")
		assert.False(t, match("xitsbabc1-sandbox-tfstate-111111111111-ap-northeast-1-an"), "前に続く")
	})

	t.Run("project の長さは形の下限と上限を持つ", func(t *testing.T) {
		t.Parallel()

		match := form(t, "iam-role", "sandbox-ci-plan")

		assert.True(t, match("itsbab-sandbox-ci-plan"), "接頭辞 + 2文字")
		assert.False(t, match("itsba-sandbox-ci-plan"), "接頭辞 + 1文字")
		assert.True(t, match("itsbabcdefghijkl-sandbox-ci-plan"), "接頭辞 + 12文字")
		assert.False(t, match("itsbabcdefghijklm-sandbox-ci-plan"), "接頭辞 + 13文字")
		assert.False(t, match("tabp-sandbox-ci-plan"), "常駐の project")
		assert.False(t, match("itsbAB-sandbox-ci-plan"), "大文字")
	})

	t.Run("alias は alias/ で始まる", func(t *testing.T) {
		t.Parallel()

		match := form(t, "kms-alias", "sandbox-tfstate")

		assert.True(t, match("alias/itsbabc1-sandbox-tfstate"))
		assert.False(t, match("itsbabc1-sandbox-tfstate"))
		assert.False(t, match("alias/itsbabc1-sandbox-tfstate-x"))
	})

	t.Run("後ろと region の記号は字面として読む", func(t *testing.T) {
		t.Parallel()

		match := form(t, "iam-role", "a.b")

		assert.True(t, match("itsbabc1-a.b"))
		assert.False(t, match("itsbabc1-axb"))
	})

	t.Run("名前が無いか、ID で見分ける種類は形を持たない", func(t *testing.T) {
		t.Parallel()

		bucket, _ := LookupKind("s3-bucket")
		key, _ := LookupKind("kms-key")

		assert.Nil(t, bucket.Form(project, nil, "ap-northeast-1"))
		assert.Nil(t, key.Form(project, []string{"x"}, "ap-northeast-1"))
	})
}

func regexpMatch(t *testing.T, pattern, s string) bool {
	t.Helper()

	re, err := regexp.Compile(pattern)
	require.NoError(t, err)

	return re.MatchString(s)
}

func TestKind_Form_addedKinds(t *testing.T) {
	t.Parallel()

	const project = `itae[0-9a-z]{2,12}`

	form := func(t *testing.T, kind string, names ...string) func(string) bool {
		t.Helper()

		k, ok := LookupKind(kind)
		require.True(t, ok)

		re := k.Form(project, names, "ap-northeast-1")
		require.NotNil(t, re)

		return re.MatchString
	}

	for _, kind := range []string{"log-group", "log-delivery-source", "log-delivery-destination", "cloudtrail-trail"} {
		t.Run(kind+" は project と後ろの形だけを受け、AccountRegionToken を字面として読む", func(t *testing.T) {
			t.Parallel()

			match := form(t, kind, "sandbox-audit", "sandbox-{account-region}-x")

			assert.True(t, match("itae1a2b-sandbox-audit"))
			assert.False(t, match("itae1a2b-sandbox-audit-x"))
			assert.False(t, match("x-itae1a2b-sandbox-audit"))
			assert.False(t, match("itsb1a2b-sandbox-audit"))
			assert.False(t, match("itae1a2b-sandbox-111111111111-ap-northeast-1-an-x"))
		})
	}

	t.Run("alarm は、AccountRegionToken の位置に、12桁・region・an の並びだけを受ける", func(t *testing.T) {
		t.Parallel()

		match := form(t, "metric-alarm", "sandbox-audit-{account-region}-delivery-stalled", "sandbox-audit-cfg-replication-failed")

		assert.True(t, match("itae1a2b-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled"))
		assert.True(t, match("itae1a2b-sandbox-audit-cfg-replication-failed"))
		assert.False(t, match("itae1a2b-sandbox-audit-11111111111-ap-northeast-1-an-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-1111111111111-ap-northeast-1-an-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-11111111111a-ap-northeast-1-an-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-111111111111-us-east-1-an-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-111111111111-ap-northeast-1-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-{account-region}-delivery-stalled"))
		assert.False(t, match("itae1a2b-sandbox-audit-111111111111-apXnortheast-1-an-delivery-stalled"))
	})
}

func Test_plainForm(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "p-n", plainForm("p", "n", "r"))
}

func TestKind_Lead(t *testing.T) {
	t.Parallel()

	alias, _ := LookupKind("kms-alias")
	bucket, _ := LookupKind("s3-bucket")

	assert.Equal(t, "alias/itsb", alias.Lead("itsb"))
	assert.Equal(t, "itsbabc1", bucket.Lead("itsbabc1"))

	t.Run("名前の形は、頭の字面で始まる名前だけを受ける", func(t *testing.T) {
		t.Parallel()

		for _, k := range Kinds() {
			if k.Identity != ByName {
				continue
			}

			re := k.Form("itsbabc1", []string{"x"}, "ap-northeast-1")
			assert.Contains(t, re.String(), "^"+regexp.QuoteMeta(k.Lead("itsbabc1"))+"-", k.Name)
		}
	})
}
