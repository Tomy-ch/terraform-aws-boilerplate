package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	noRetention = `{"RetentionConfigurations":[]}`
	slrCall     = "iam get-role --role-name AWSServiceRoleForConfig" + tail
)

func retentionCall(region string) string {
	return "configservice describe-retention-configurations --region " + region + tail
}

func Test_removed(t *testing.T) {
	t.Parallel()

	t.Run("宣言の置き場の region を順に読み、最後に service-linked role を読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			retentionCall(home): {Out: noRetention}, retentionCall(other): {Out: noRetention}, slrCall: cliError("NoSuchEntity", "GetRole"),
		}).withRecord(t, testRecord())
		s, out := newStage(t, h)

		require.NoError(t, removed((&fakeClock{}).clock())(s))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, []string{retentionCall(home), retentionCall(other), slrCall}, h.aws.Calls)
		assert.Equal(t, 3, strings.Count(out.String(), "✅"))
		assertPublic(t, out.String())
	})

	t.Run("home に retention が残っても、次の region と role を確かめ、NG の行に region と数を添える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			retentionCall(home): {Out: retention}, retentionCall(other): {Out: noRetention}, slrCall: cliError("NoSuchEntity", "GetRole"),
		})
		s, out := newStage(t, h)

		require.NoError(t, removed((&fakeClock{}).clock())(s))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Equal(t, []string{retentionCall(home), retentionCall(other), slrCall}, h.aws.Calls)

		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		require.Len(t, lines, 5, out.String())
		assert.Equal(t, "❌ region に retention configuration が destroy の後に残っている", lines[0])
		assert.Contains(t, lines[1], "region="+home)
		assert.Contains(t, lines[1], "count=1")
		assert.Equal(t, "✅ Config の service-linked role が残っていない", lines[4], "role の行は region を持たない")
		assertPublic(t, out.String())
	})

	t.Run("us-east-1 にだけ retention が残っていれば、不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			retentionCall(home): {Out: noRetention}, retentionCall(other): {Out: retention}, slrCall: cliError("NoSuchEntity", "GetRole"),
		}).withRecord(t, testRecord())
		s, out := newStage(t, h)

		require.NoError(t, removed((&fakeClock{}).clock())(s))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ region に retention configuration が destroy の後に残っている")
		assertPublic(t, out.String())
	})

	t.Run("apply の記録が無くても、宣言の置き場と -region から region を決めて読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{
			retentionCall(home): {Out: noRetention}, retentionCall(other): {Out: noRetention}, slrCall: cliError("NoSuchEntity", "GetRole"),
		})
		s, _ := newStage(t, h)

		require.NoError(t, removed((&fakeClock{}).clock())(s))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, []string{retentionCall(home), retentionCall(other), slrCall}, h.aws.Calls)
	})

	t.Run("宣言の置き場が使うリージョンと違えば、何も起動せず読めない記録を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)

		for _, kind := range []string{"config-recorder", "config-delivery-channel"} {
			kd := s.Decl.Kinds[kind]
			kd.Names = kd.Names[:1]
			s.Decl.Kinds[kind] = kd
		}

		require.ErrorIs(t, removed((&fakeClock{}).clock())(s), replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("region の読み取りが失敗すれば、残りの region と role を読まずに返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: "x"}}).withRecord(t, testRecord())
		s, _ := newStage(t, h)

		require.ErrorIs(t, removed((&fakeClock{}).clock())(s), replica.ErrResponse)
		assert.Equal(t, []string{retentionCall(home)}, h.aws.Calls)
	})
}

func Test_checkNoRetention(t *testing.T) {
	t.Parallel()

	t.Run("retention が1つも無ければ合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: noRetention}})
		s, out := newStage(t, h)

		require.NoError(t, checkNoRetention(s, home))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ region に retention configuration が残っていない")
	})

	t.Run("retention が残っていれば、その数を添えて不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: retention}})
		s, out := newStage(t, h)

		require.NoError(t, checkNoRetention(s, home))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "count=1")
		assertPublic(t, out.String())
	})

	for name, body := range map[string]string{
		"JSON でない":                       "x",
		"RetentionConfigurations が無い":    `{}`,
		"RetentionConfigurations が null": `{"RetentionConfigurations":null}`,
		"続きの頁が在る":                        `{"RetentionConfigurations":[],"NextToken":"t"}`,
		"頁の欄が null":                      `{"RetentionConfigurations":[],"NextToken":null}`,
		"頁の欄が文字列でない":                     `{"RetentionConfigurations":[],"NextToken":1}`,
		"同じ key の重なりで頁の欄を空にする":           `{"RetentionConfigurations":[],"NextToken":"t","NextToken":""}`,
		"同じ key の重なりで一覧を空にする":            `{"RetentionConfigurations":[{"Name":"default"}],"RetentionConfigurations":[]}`,
	} {
		t.Run("応答が"+name+"なら、読めない応答にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: body}})
			s, _ := newStage(t, h)

			require.ErrorIs(t, checkNoRetention(s, home), replica.ErrResponse)
			assert.NoError(t, s.Report.Result())
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Err: replica.ErrAWS}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkNoRetention(s, home), replica.ErrAWS)
	})
}

func Test_awaitSLRGone(t *testing.T) {
	t.Parallel()

	t.Run("NoSuchEntity なら待たずに合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: cliError("NoSuchEntity", "GetRole")})
		s, out := newStage(t, h)
		clk := &fakeClock{}

		require.NoError(t, awaitSLRGone(s, clk.clock()))
		require.NoError(t, s.Report.Result())
		assert.Contains(t, out.String(), "✅ Config の service-linked role が残っていない")
		assert.Empty(t, clk.slept)
	})

	t.Run("読めるうちは間隔を空けて読み直し、6回目に NoSuchEntity なら合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.aws.Queue[slrCall] = append(slices.Repeat([]replicatest.Result{{Out: slrTagged}}, 5), cliError("NoSuchEntity", "GetRole"))
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		require.NoError(t, awaitSLRGone(s, clk.clock()))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, slices.Repeat([]time.Duration{10 * time.Second}, 5), clk.slept)
		assert.Len(t, h.aws.Calls, 6)
	})

	t.Run("6回読めれば、10秒を5回待って不合格にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: {Out: slrTagged}})
		s, out := newStage(t, h)
		clk := &fakeClock{}

		require.NoError(t, awaitSLRGone(s, clk.clock()))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ Config の service-linked role が destroy の後に残っている")
		assert.Len(t, h.aws.Calls, 6)
		assert.Equal(t, slices.Repeat([]time.Duration{10 * time.Second}, 5), clk.slept)
	})

	t.Run("NoSuchEntity でない拒否は、読み直さずに読めない応答にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: cliError("AccessDenied", "GetRole")})
		s, out := newStage(t, h)
		clk := &fakeClock{}

		require.ErrorIs(t, awaitSLRGone(s, clk.clock()), replica.ErrResponse)
		assert.NoError(t, s.Report.Result())
		assert.Len(t, h.aws.Calls, 1)
		assert.Empty(t, clk.slept)
		assertPublic(t, out.String())
	})

	t.Run("aws CLI の応答でない失敗は、その失敗のまま、読み直さずに返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: {Err: replica.ErrAWS}})
		s, _ := newStage(t, h)
		clk := &fakeClock{}

		require.ErrorIs(t, awaitSLRGone(s, clk.clock()), replica.ErrAWS)
		assert.Len(t, h.aws.Calls, 1)
		assert.Empty(t, clk.slept)
	})
}
