package main

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	listOne    = `{"ConfigurationRecorderSummaries":[{"name":"` + name + `"}]}`
	statusOn   = `{"ConfigurationRecordersStatus":[{"name":"` + name + `","recording":true}]}`
	channelOK  = `{"DeliveryChannels":[{"name":"` + name + `","s3BucketName":"` + bucket + `","s3KmsKeyArn":"` + keyARN + `"}]}`
	retention  = `{"RetentionConfigurations":[{"Name":"default","RetentionPeriodInDays":30}]}`
	slrTagged  = `{"Role":{"Arn":"` + slrARN + `","Tags":[{"Key":"tabp:run","Value":"` + thisRun + `"},{"Key":"tabp:usecase","Value":"account-baseline"}]}}`
	describeKV = "configservice describe-configuration-recorders"
)

// recorderBody は、region の recorder の応答。global は includeGlobalResourceTypes。
func recorderBody(global bool) string {
	g := "false"
	if global {
		g = "true"
	}

	return `{"ConfigurationRecorders":[{"name":"` + name + `","roleARN":"` + slrARN + `","recordingGroup":{"allSupported":true,"includeGlobalResourceTypes":` + g + `}}]}`
}

// regionCalls は、region の確かめが順に送る要求。
func regionCalls(region string) []string {
	end := " --region " + region + tail

	return []string{
		"configservice list-configuration-recorders" + end,
		describeKV + " --configuration-recorder-names " + name + end,
		"configservice describe-configuration-recorder-status --configuration-recorder-names " + name + end,
		"configservice describe-delivery-channels" + end,
		"configservice describe-retention-configurations" + end,
	}
}

// regionResponses は、region の Config が宣言どおりの応答。FakeAWS の key は呼び出しの全文。
func regionResponses(region string, global bool) map[string]replicatest.Result {
	c := regionCalls(region)

	return map[string]replicatest.Result{
		c[0]: {Out: listOne}, c[1]: {Out: recorderBody(global)}, c[2]: {Out: statusOn}, c[3]: {Out: channelOK}, c[4]: {Out: retention},
	}
}

func Test_recording(t *testing.T) {
	t.Parallel()

	t.Run("記録が無ければ、何も起動せず前提が無いことを返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)

		require.ErrorIs(t, recording(s), replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("service-linked role を読み、宣言の置き場の region を順に確かめ、home でだけグローバルな resource の記録を求める", func(t *testing.T) {
		t.Parallel()

		responses := map[string]replicatest.Result{slrCall: {Out: slrTagged}}
		maps.Copy(responses, regionResponses(home, true))
		maps.Copy(responses, regionResponses(other, false))

		h := newHarness(t, responses).withRecord(t, testRecord())
		s, out := newStage(t, h)

		require.NoError(t, recording(s))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, slices.Concat([]string{slrCall}, regionCalls(home), regionCalls(other)), h.aws.Calls)
		assertPublic(t, out.String())
	})

	t.Run("記録は読めても宣言の置き場が us-east-1 を欠けば、何も起動せず読めない記録を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)
		homeOnly(t, s, h)

		require.ErrorIs(t, recording(s), replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("us-east-1 の recorder がグローバルな resource を記録していれば、不合格にする", func(t *testing.T) {
		t.Parallel()

		responses := map[string]replicatest.Result{"iam get-role --role-name AWSServiceRoleForConfig" + tail: {Out: slrTagged}}
		maps.Copy(responses, regionResponses(home, true))
		maps.Copy(responses, regionResponses(other, true))

		h := newHarness(t, responses).withRecord(t, testRecord())
		s, _ := newStage(t, h)

		require.NoError(t, recording(s))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
	})
}

func Test_checkSLR(t *testing.T) {
	t.Parallel()

	const call = "iam get-role --role-name AWSServiceRoleForConfig" + tail

	t.Run("ARN と2つの tag が合えば合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: slrTagged}})
		s, out := newStage(t, h)

		require.NoError(t, checkSLR(s, testTarget(), thisRun))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, 2, strings.Count(out.String(), "✅"))
		assert.Equal(t, []string{call}, h.aws.Calls)
		assertPublic(t, out.String())
	})

	for name, body := range map[string]string{
		"run の tag がほかの run": strings.Replace(slrTagged, thisRun, "itabzzzz", 1),
		"usecase の tag が違う":  strings.Replace(slrTagged, `"account-baseline"`, `"audit-evidence"`, 1),
		"tag を持たない":          `{"Role":{"Arn":"` + slrARN + `"}}`,
		"run の tag だけを持つ":    `{"Role":{"Arn":"` + slrARN + `","Tags":[{"Key":"tabp:run","Value":"` + thisRun + `"}]}}`,
	} {
		t.Run(name+"なら、tag の確かめだけを不合格にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{call: {Out: body}})
			s, out := newStage(t, h)

			require.NoError(t, checkSLR(s, testTarget(), thisRun))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out.String(), "✅"))
			assert.Contains(t, out.String(), "❌ Config の service-linked role が、この run と usecase の tag を持たない")
			assertPublic(t, out.String())
		})
	}

	t.Run("ARN がほかのアカウントの形なら、ARN の確かめを不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: strings.Replace(slrTagged, account, "222222222222", 1)}})
		s, out := newStage(t, h)

		require.NoError(t, checkSLR(s, testTarget(), thisRun))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ Config の service-linked role の ARN が、この run のアカウントの形でない")
	})

	for name, body := range map[string]string{"Role の無い応答": `{}`, "JSON でない応答": `x`} {
		t.Run(name+"は、読めない応答にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{call: {Out: body}})
			s, _ := newStage(t, h)

			require.ErrorIs(t, checkSLR(s, testTarget(), thisRun), replica.ErrResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Err: replica.ErrAWS}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkSLR(s, testTarget(), thisRun), replica.ErrAWS)
	})
}

func Test_checkRegion(t *testing.T) {
	t.Parallel()

	t.Run("home では、グローバルな resource を記録する recorder を合格にし、recorder・channel・retention の順に読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, regionResponses(home, true))
		s, out := newStage(t, h)

		require.NoError(t, checkRegion(s, testTarget(), home))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, 5, strings.Count(out.String(), "✅"))
		assert.Equal(t, regionCalls(home), h.aws.Calls)

		end := []string{"--region", home, "--output", "json"}
		assert.Equal(t, [][]string{
			append([]string{"configservice", "list-configuration-recorders"}, end...),
			append([]string{"configservice", "describe-configuration-recorders", "--configuration-recorder-names", name}, end...),
			append([]string{"configservice", "describe-configuration-recorder-status", "--configuration-recorder-names", name}, end...),
			append([]string{"configservice", "describe-delivery-channels"}, end...),
			append([]string{"configservice", "describe-retention-configurations"}, end...),
		}, h.aws.CallArgs)
		assertPublic(t, out.String())
	})

	t.Run("home の外で、グローバルな resource を記録しない recorder を合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, regionResponses(other, false))
		s, out := newStage(t, h)

		require.NoError(t, checkRegion(s, testTarget(), other))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ recorder は service-linked role を使い、すべての種類を記録し、グローバルな resource を home でだけ記録する")
	})

	t.Run("home の外で、グローバルな resource を記録する recorder を不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, regionResponses(other, true))
		s, out := newStage(t, h)

		require.NoError(t, checkRegion(s, testTarget(), other))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ recorder の role・記録の範囲・グローバルな resource の記録が、宣言と違う")
	})

	t.Run("home で、グローバルな resource を記録しない recorder を不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, regionResponses(home, false))
		s, _ := newStage(t, h)

		require.NoError(t, checkRegion(s, testTarget(), home))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
	})

	t.Run("recorder の確かめが aws の失敗で止まれば、channel を読まない", func(t *testing.T) {
		t.Parallel()

		r := regionResponses(home, true)
		r[regionCalls(home)[0]] = replicatest.Result{Err: replica.ErrAWS}

		h := newHarness(t, r)
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkRegion(s, testTarget(), home), replica.ErrAWS)
		assert.Equal(t, regionCalls(home)[:1], h.aws.Calls)
	})

	t.Run("channel の確かめが aws の失敗で止まれば、retention を読まない", func(t *testing.T) {
		t.Parallel()

		r := regionResponses(home, true)
		r[regionCalls(home)[3]] = replicatest.Result{Err: replica.ErrAWS}

		h := newHarness(t, r)
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkRegion(s, testTarget(), home), replica.ErrAWS)
		assert.Equal(t, regionCalls(home)[:4], h.aws.Calls)
	})
}

func Test_checkRecorder(t *testing.T) {
	t.Parallel()

	calls := regionCalls(home)

	for name, list := range map[string]string{
		"利用者の recorder が無い":            `{"ConfigurationRecorderSummaries":[]}`,
		"利用者の recorder がほかの名前":         `{"ConfigurationRecorderSummaries":[{"name":"default"}]}`,
		"利用者の recorder が2つ":            `{"ConfigurationRecorderSummaries":[{"name":"` + name + `"},{"name":"default"}]}`,
		"この run の recorder が利用者のものでない": `{"ConfigurationRecorderSummaries":[{"name":"` + name + `","servicePrincipal":"securityhub.amazonaws.com"}]}`,
	} {
		t.Run(name+"なら、不合格にして recorder を読まない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{calls[0]: {Out: list}})
			s, out := newStage(t, h)

			require.NoError(t, checkRecorder(s, testTarget(), home))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), "❌ region の利用者の recorder が、この run の recorder の1つだけでない")
			assert.Equal(t, calls[:1], h.aws.Calls)
		})
	}

	t.Run("service-linked の recorder は数えない", func(t *testing.T) {
		t.Parallel()

		r := regionResponses(home, true)
		r[calls[0]] = replicatest.Result{Out: `{"ConfigurationRecorderSummaries":[{"name":"` + name + `"},{"name":"x","servicePrincipal":"securityhub.amazonaws.com"}]}`}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.NoError(t, checkRecorder(s, testTarget(), home))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, 3, strings.Count(out.String(), "✅"))
	})

	for name, body := range map[string]string{
		"role がほかの role": strings.Replace(recorderBody(true), slrARN, "arn:aws:iam::"+account+":role/x", 1),
		"すべての種類を記録しない":   strings.Replace(recorderBody(true), `"allSupported":true`, `"allSupported":false`, 1),
	} {
		t.Run(name+"なら、recorder の確かめを不合格にする", func(t *testing.T) {
			t.Parallel()

			r := regionResponses(home, true)
			r[calls[1]] = replicatest.Result{Out: body}

			h := newHarness(t, r)
			s, out := newStage(t, h)

			require.NoError(t, checkRecorder(s, testTarget(), home))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), "❌ recorder の role・記録の範囲・グローバルな resource の記録が、宣言と違う")
		})
	}

	t.Run("記録中でなければ、status の確かめを不合格にする", func(t *testing.T) {
		t.Parallel()

		r := regionResponses(home, true)
		r[calls[2]] = replicatest.Result{Out: strings.Replace(statusOn, "true", "false", 1)}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.NoError(t, checkRecorder(s, testTarget(), home))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ recorder が記録中でない")
	})

	for name, c := range map[string]struct {
		at   int
		body string
	}{
		"一覧が欄を持たない":                {0, `{}`},
		"一覧に続きの頁が在る":               {0, `{"ConfigurationRecorderSummaries":[{"name":"` + name + `"}],"NextToken":"t"}`},
		"recorder が0件":             {1, `{"ConfigurationRecorders":[]}`},
		"recorder が2件":             {1, `{"ConfigurationRecorders":[` + strings.TrimSuffix(strings.TrimPrefix(recorderBody(true), `{"ConfigurationRecorders":[`), `]}`) + `,{"name":"x"}]}`},
		"recorder の名前が違う":          {1, strings.Replace(recorderBody(true), `"name":"`+name+`"`, `"name":"default"`, 1)},
		"recorder が記録の範囲を持たない":     {1, `{"ConfigurationRecorders":[{"name":"` + name + `","roleARN":"` + slrARN + `"}]}`},
		"グローバルな記録の欄が無い":            {1, strings.Replace(recorderBody(false), `,"includeGlobalResourceTypes":false`, ``, 1)},
		"すべての種類の欄が null":           {1, strings.Replace(recorderBody(false), `"allSupported":true`, `"allSupported":null`, 1)},
		"status が recording を持たない": {2, `{"ConfigurationRecordersStatus":[{"name":"` + name + `"}]}`},
		"status が0件":               {2, `{"ConfigurationRecordersStatus":[]}`},
		"status が2件":               {2, `{"ConfigurationRecordersStatus":[{"recording":true},{"recording":true}]}`},
		"status の名前が無い":            {2, `{"ConfigurationRecordersStatus":[{"recording":true}]}`},
		"status の名前が違う":            {2, `{"ConfigurationRecordersStatus":[{"name":"default","recording":true}]}`},
	} {
		t.Run(name+"なら、読めない応答にし、その確かめの行を出さない", func(t *testing.T) {
			t.Parallel()

			r := regionResponses(home, true)
			r[calls[c.at]] = replicatest.Result{Out: c.body}

			h := newHarness(t, r)
			s, out := newStage(t, h)

			require.ErrorIs(t, checkRecorder(s, testTarget(), home), replica.ErrResponse)
			assert.Equal(t, c.at, strings.Count(out.String(), "✅"))
			assert.NotContains(t, out.String(), "❌")
		})
	}

	t.Run("home の外でグローバルな記録の欄が無ければ、false と読まずに読めない応答にする", func(t *testing.T) {
		t.Parallel()

		r := regionResponses(other, false)
		r[regionCalls(other)[1]] = replicatest.Result{Out: strings.Replace(recorderBody(false), `,"includeGlobalResourceTypes":false`, ``, 1)}

		h := newHarness(t, r)
		s, out := newStage(t, h)

		require.ErrorIs(t, checkRecorder(s, testTarget(), other), replica.ErrResponse)
		assert.NotContains(t, out.String(), "✅ recorder は")
	})
}

func Test_checkChannel(t *testing.T) {
	t.Parallel()

	call := regionCalls(home)[3]

	t.Run("この run の配信先へ配信する1つだけなら合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: channelOK}})
		s, out := newStage(t, h)

		require.NoError(t, checkChannel(s, testTarget(), home))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ region の delivery channel は、この run の配信先の Bucket と鍵へ配信する1つだけ")
	})

	for name, body := range map[string]string{
		"channel が無い": `{"DeliveryChannels":[]}`,
		"channel が2つ": `{"DeliveryChannels":[` + strings.TrimSuffix(strings.TrimPrefix(channelOK, `{"DeliveryChannels":[`), `]}`) + `,{"name":"default"}]}`,
		"名前が違う":       strings.Replace(channelOK, `"name":"`+name+`"`, `"name":"default"`, 1),
		"Bucket が違う":  strings.Replace(channelOK, `"s3BucketName":"`+bucket, `"s3BucketName":"x`, 1),
		"鍵を持たない":      `{"DeliveryChannels":[{"name":"` + name + `","s3BucketName":"` + bucket + `"}]}`,
	} {
		t.Run(name+"なら不合格", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{call: {Out: body}})
			s, out := newStage(t, h)

			require.NoError(t, checkChannel(s, testTarget(), home))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), "❌ region の delivery channel が、この run の配信先の Bucket と鍵へ配信する1つだけでない")
			assertPublic(t, out.String())
		})
	}

	t.Run("欄の無い応答は、読めない応答にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: `{}`}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkChannel(s, testTarget(), home), replica.ErrResponse)
	})
}

func Test_checkRetention(t *testing.T) {
	t.Parallel()

	call := regionCalls(home)[4]

	t.Run("保持日数30日の1つだけなら合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: retention}})
		s, out := newStage(t, h)

		require.NoError(t, checkRetention(s, home))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ region の retention configuration は1つで、保持日数は30日")
		assertPublic(t, out.String())
	})

	for name, body := range map[string]string{
		"retention が無い": `{"RetentionConfigurations":[]}`,
		"保持日数が31日":      strings.Replace(retention, "30", "31", 1),
		"retention が2つ": `{"RetentionConfigurations":[{"RetentionPeriodInDays":30},{"RetentionPeriodInDays":30}]}`,
	} {
		t.Run(name+"なら不合格", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{call: {Out: body}})
			s, out := newStage(t, h)

			require.NoError(t, checkRetention(s, home))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), "❌ region の retention configuration が、保持日数30日の1つだけでない")
		})
	}

	t.Run("欄の無い応答は、読めない応答にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: `{}`}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkRetention(s, home), replica.ErrResponse)
	})

	t.Run("保持日数30日の1件でも続きの頁が在れば、合格にせず読めない応答にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{call: {Out: `{"RetentionConfigurations":[{"RetentionPeriodInDays":30}],"NextToken":"t"}`}})
		s, out := newStage(t, h)

		require.ErrorIs(t, checkRetention(s, home), replica.ErrResponse)
		assert.NotContains(t, out.String(), "✅")
	})
}
