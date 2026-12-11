package replica

import (
	"regexp"
	"testing"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKinds(t *testing.T) {
	t.Parallel()

	t.Run("公開の行に並べる順で26種類を返す", func(t *testing.T) {
		t.Parallel()

		var names []string
		for _, k := range Kinds() {
			names = append(names, k.Name)
		}

		assert.Equal(t, []string{
			"s3-bucket", "kms-key", "kms-alias", "iam-role",
			"log-group", "log-delivery-source", "log-delivery-destination", "metric-alarm", "cloudtrail-trail",
			"vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "sns-topic",
			"iam-policy", "scheduler-schedule-group", "scheduler-schedule", "chatbot-slack-channel", "sns-subscription", "ecr-repository",
			"config-recorder", "config-delivery-channel", "events-rule", "events-target", "sqs-queue",
		}, names)
	})

	t.Run("空の一覧を受ける種類は、消し方に none だけを持つ（掃除の照合は正の対照を持たない）", func(t *testing.T) {
		t.Parallel()

		var emptyOK []string

		for _, k := range Kinds() {
			if k.EmptyOK {
				emptyOK = append(emptyOK, k.Name)

				assert.Equal(t, []string{DeleteNone}, k.Deletes, k.Name)
				assert.NotEqual(t, ByKey, k.Identity, k.Name)
			}
		}

		assert.Equal(t, []string{
			"log-group", "log-delivery-source", "log-delivery-destination", "metric-alarm", "cloudtrail-trail",
			"vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "sns-topic",
			"iam-policy", "scheduler-schedule-group", "scheduler-schedule", "chatbot-slack-channel", "sns-subscription", "ecr-repository",
			"config-recorder", "config-delivery-channel", "events-rule", "events-target", "sqs-queue",
		}, emptyOK)
	})

	t.Run("ID で見分ける種類は、消し方に none だけを持ち、空の一覧を受け、ID の形を持つ。ほかの種類は ID の形を持たない", func(t *testing.T) {
		t.Parallel()

		identities := map[string]Identity{}

		for _, k := range Kinds() {
			byID := k.Identity == ByTaggedID || k.Identity == ByMembership

			assert.Equal(t, byID, k.IDPattern() != nil, k.Name)

			if byID {
				identities[k.Name] = k.Identity

				assert.Equal(t, []string{DeleteNone}, k.Deletes, k.Name)
				assert.True(t, k.EmptyOK, k.Name)
			}
		}

		assert.Equal(t, map[string]Identity{
			"vpc": ByTaggedID, "subnet": ByTaggedID, "route-table": ByTaggedID, "security-group": ByTaggedID, "vpc-endpoint": ByMembership,
		}, identities)
	})

	t.Run("所属で列挙する種類は、VPC のほかの ID で見分ける種類とちょうど同じ", func(t *testing.T) {
		t.Parallel()

		var member []string

		for _, k := range Kinds() {
			if k.Member {
				member = append(member, k.Name)
			}
		}

		assert.Equal(t, []string{"subnet", "route-table", "security-group", "vpc-endpoint"}, member)
	})

	t.Run("要素が region を書ける種類は7つだけ（rule・target・queue は run の region にだけ置く）", func(t *testing.T) {
		t.Parallel()

		var perRegion []string

		for _, k := range Kinds() {
			if k.PerRegion {
				perRegion = append(perRegion, k.Name)
			}
		}

		assert.Equal(t, []string{
			"kms-key", "kms-alias", "sns-topic", "scheduler-schedule-group", "scheduler-schedule", "config-recorder", "config-delivery-channel",
		}, perRegion)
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

		_, ok := LookupKind("efs-file-system")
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

	for _, kind := range []string{"log-group", "log-delivery-source", "log-delivery-destination", "cloudtrail-trail", "sns-topic", "ecr-repository", "events-rule", "sqs-queue"} {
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

	t.Run("repository は、名前の `/` を字面として読む", func(t *testing.T) {
		t.Parallel()

		match := form(t, "ecr-repository", "sandbox/api", "sandbox/worker")

		assert.True(t, match("itae1a2b-sandbox/api"))
		assert.True(t, match("itae1a2b-sandbox/worker"))
		assert.False(t, match("itae1a2b-sandbox/apix"))
		assert.False(t, match("itae1a2b-sandbox/api/v2"))
		assert.False(t, match("itae1a2b-sandbox-api"))
		assert.False(t, match("itae1a2b-sandbox/"))
	})

	t.Run("repository の宣言の name は、<env>/<論理名> の形だけを受ける", func(t *testing.T) {
		t.Parallel()

		decl := func(name string) string {
			return `{"usecase":"image-registry","name_prefix":"itir","project_max_length":20,"fixture_vars":[],
"kinds":{"ecr-repository":{"names":[{"name":"` + name + `","output":"repository_name"}],"delete":"none"}},
"residue":[],"probes":["settings"],"destroy":["clean"]}`
		}

		for _, name := range []string{"sandbox/api", "sandbox/api-v2", "dev-2/a1"} {
			_, err := read(t, decl(name))
			require.NoError(t, err, name)
		}

		for _, name := range []string{"sandbox-api", "sandbox//api", "sandbox/api/v2", "sandbox/", "/api", "sandbox/-api", "sandbox/api-", "-dev/api", "dev-/api", "dev--2/api", "Dev/api"} {
			_, err := read(t, decl(name))
			require.ErrorIs(t, err, ErrDeclaration, name)
			assert.ErrorContains(t, err, "kinds の ecr-repository の names の name", name)
		}
	})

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

func TestKind_IDPattern(t *testing.T) {
	t.Parallel()

	for kind, lead := range map[string]string{"vpc": "vpc-", "subnet": "subnet-", "route-table": "rtb-", "security-group": "sg-", "vpc-endpoint": "vpce-"} {
		t.Run(kind+" は、頭の字面に16進の小文字を 8 桁から 17 桁続けた ID だけを受ける", func(t *testing.T) {
			t.Parallel()

			k, ok := LookupKind(kind)
			require.True(t, ok)

			match := k.IDPattern().MatchString

			assert.True(t, match(lead+"0a1b2c3d"), "8 桁")
			assert.False(t, match(lead+"0a1b2c3"), "7 桁")
			assert.True(t, match(lead+"0a1b2c3d4e5f6a7b8"), "17 桁")
			assert.False(t, match(lead+"0a1b2c3d4e5f6a7b8c"), "18 桁")
			assert.False(t, match(lead+"0A1B2C3D"), "大文字")
			assert.False(t, match(lead+"0a1b2c3g"), "16進でない字")
			assert.False(t, match("x"+lead+"0a1b2c3d"), "前に続く")
			assert.False(t, match(lead+"0a1b2c3d\n"), "後ろに続く")
			assert.False(t, match("0a1b2c3d"), "頭の字面が無い")
		})
	}

	t.Run("VPC の ID の形は、endpoint の ID を受けない（頭の字面を字面として読む）", func(t *testing.T) {
		t.Parallel()

		vpc, _ := LookupKind("vpc")

		assert.False(t, vpc.IDPattern().MatchString("vpce-0a1b2c3d"))
		assert.False(t, vpc.IDPattern().MatchString("vpcx0a1b2c3d"))
	})

	t.Run("名前で見分ける種類と鍵は、ID の形を持たない", func(t *testing.T) {
		t.Parallel()

		for _, kind := range []string{"s3-bucket", "kms-key", "sns-topic"} {
			k, _ := LookupKind(kind)

			assert.Nil(t, k.IDPattern(), kind)
		}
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

func TestReadDeclaration_events(t *testing.T) {
	t.Parallel()

	decl := func(kinds string) string {
		return `{"usecase":"security-tooling","name_prefix":"itst","project_max_length":20,"fixture_vars":[],"kinds":{` + kinds +
			`},"residue":[],"probes":["wiring"],"destroy":["clean"]}`
	}

	const (
		rule   = `"events-rule":{"names":[{"name":"security-sec-guardduty","output":"rule_name"}],"delete":"none"}`
		target = `"events-target":{"count":1,"delete":"none"}`
		queue  = `"sqs-queue":{"names":[{"name":"security-sec-guardduty-dlq","output":"queue_name"}],"delete":"none"}`
	)

	t.Run("rule・target・queue を受け、target の数は rule の1つあたりの数に rule の数を掛けた数", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, decl(rule+","+target+","+queue))
		require.NoError(t, err)
		assert.Equal(t, 1, d.Count("events-target"))
		assert.Zero(t, d.Recorded("events-target"))
		assert.Equal(t, []string{"events-rule", "events-target", "sqs-queue"}, d.DeclaredKinds())
	})

	t.Run("rule 2つ・rule の1つあたり 3 の target は 6", func(t *testing.T) {
		t.Parallel()

		rules := `"events-rule":{"names":[{"name":"security-a","output":"a_name"},{"name":"security-b","output":"b_name"}],"delete":"none"}`

		d, err := read(t, decl(rules+`,"events-target":{"count":3,"delete":"none"}`))
		require.NoError(t, err)
		assert.Equal(t, 6, d.Count("events-target"))
		assert.Zero(t, d.Recorded("events-target"))
	})

	for name, c := range map[string]struct{ kinds, reason string }{
		"rule の無い target":       {target + "," + queue, "kinds の events-target は、events-rule の宣言が要ります"},
		"target の消し方が none でない": {rule + `,"events-target":{"count":1,"delete":"nuke"}`, "kinds の events-target の delete"},
		"queue の消し方が none でない":  {`"sqs-queue":{"names":[{"name":"x","output":"queue_name"}],"delete":"nuke"}`, "kinds の sqs-queue の delete"},
		"rule の要素が region を書く":  {`"events-rule":{"names":[{"name":"x","output":"rule_name","region":"us-east-1"}],"delete":"none"}`, "kinds の events-rule"},
		"queue の要素が region を書く": {`"sqs-queue":{"names":[{"name":"x","output":"queue_name","region":"us-east-1"}],"delete":"none"}`, "kinds の sqs-queue"},
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, decl(c.kinds))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}
}
