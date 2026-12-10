package main

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func recordersCall(region string) string {
	return "configservice list-configuration-recorders --region " + region + tail
}

func channelsCall(region string) string {
	return "configservice describe-delivery-channels --region " + region + tail
}

const (
	noRecorders = `{"ConfigurationRecorderSummaries":[]}`
	noChannels  = `{"DeliveryChannels":[]}`
	// serviceRecorder は、サービスが作った recorder だけを持つ一覧（利用者の recorder は無い）。
	serviceRecorder = `{"ConfigurationRecorderSummaries":[{"name":"AWSConfigurationRecorderForX","servicePrincipal":"x.amazonaws.com"}]}`
)

func Test_checkAbsent(t *testing.T) {
	t.Parallel()

	t.Run("一覧が空なら、引数列に region を持ち、OK の行を出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: noRetention}})
		s, out := newStage(t, h)

		require.NoError(t, checkAbsent(s, home, retentionAfter))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, "✅ region に retention configuration が残っていない\n", out.String())
		assert.Equal(t, []string{retentionCall(home)}, h.aws.Calls)
	})

	t.Run("数える要素が在れば、その数を添えて NG の行を出す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Out: retention}})
		s, out := newStage(t, h)

		require.NoError(t, checkAbsent(s, home, retentionAfter))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ region に retention configuration が destroy の後に残っている")
		assert.Contains(t, out.String(), "count=1")
		assertPublic(t, out.String())
	})

	t.Run("recorder は、サービスが作った recorder を数えず、利用者の recorder だけを数える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{recordersCall(home): {Out: serviceRecorder}})
		s, _ := newStage(t, h)

		require.NoError(t, checkAbsent(s, home, recordersBefore))
		require.NoError(t, s.Report.Result())

		h = newHarness(t, map[string]replicatest.Result{recordersCall(home): {Out: listOne}})
		s, out := newStage(t, h)

		require.NoError(t, checkAbsent(s, home, recordersBefore))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ region に利用者の recorder が在る")
		assertPublic(t, out.String())
	})

	t.Run("サービスの recorder に挟まれた利用者の recorder を、1件として数える", func(t *testing.T) {
		t.Parallel()

		mixed := `{"ConfigurationRecorderSummaries":[{"name":"AWSConfigurationRecorderForA","servicePrincipal":"a.amazonaws.com"},` +
			`{"name":"` + name + `"},{"name":"AWSConfigurationRecorderForB","servicePrincipal":"b.amazonaws.com"}]}`

		h := newHarness(t, map[string]replicatest.Result{recordersCall(home): {Out: mixed}})
		s, out := newStage(t, h)

		require.NoError(t, checkAbsent(s, home, recordersBefore))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Contains(t, out.String(), "count=1")
		assertPublic(t, out.String())
	})

	for name, body := range map[string]string{
		"一覧の要素が object でない":        `{"ConfigurationRecorderSummaries":["x"]}`,
		"servicePrincipal が文字列でない": `{"ConfigurationRecorderSummaries":[{"name":"x","servicePrincipal":1}]}`,
	} {
		t.Run(name+"なら、読めない応答にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{recordersCall(home): {Out: body}})
			s, _ := newStage(t, h)

			require.ErrorIs(t, checkAbsent(s, home, recordersBefore), replica.ErrResponse)
			assert.NoError(t, s.Report.Result())
		})
	}

	t.Run("読めない応答は、行を出さずに ErrResponse を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{channelsCall(home): {Out: `{}`}})
		s, out := newStage(t, h)

		require.ErrorIs(t, checkAbsent(s, home, channelsBefore), replica.ErrResponse)
		assert.Empty(t, out.String())
	})

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{retentionCall(home): {Err: replica.ErrAWS}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, checkAbsent(s, home, retentionAfter), replica.ErrAWS)
	})
}

func Test_readList(t *testing.T) {
	t.Parallel()

	t.Run("一覧の要素を返し、空の NextToken を受ける", func(t *testing.T) {
		t.Parallel()

		items, err := readList([]byte(`{"L":[{"a":1},{"b":2}],"NextToken":""}`), "x y", "L")
		require.NoError(t, err)
		assert.Len(t, items, 2)

		items, err = readList([]byte(`{"L":[]}`), "x y", "L")
		require.NoError(t, err)
		assert.Empty(t, items)
	})

	for name, body := range map[string]string{
		"JSON でない":             "x",
		"一覧の欄が無い":              `{}`,
		"一覧の欄が null":           `{"L":null}`,
		"一覧の欄が配列でない":           `{"L":{}}`,
		"続きの頁が在る":              `{"L":[],"NextToken":"t"}`,
		"頁の欄が null":            `{"L":[],"NextToken":null}`,
		"頁の欄が文字列でない":           `{"L":[],"NextToken":1}`,
		"同じ key の重なりで頁の欄を空にする": `{"L":[],"NextToken":"t","NextToken":""}`,
		"同じ key の重なりで一覧を空にする":  `{"L":[{"a":1}],"L":[]}`,
	} {
		t.Run(name+"なら、読めない応答にする", func(t *testing.T) {
			t.Parallel()

			_, err := readList([]byte(body), "x y", "L")
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_customerRecorder(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		item string
		want bool
	}{
		"servicePrincipal が無い":    {`{"name":"x"}`, true},
		"servicePrincipal が空":     {`{"name":"x","servicePrincipal":""}`, true},
		"servicePrincipal が null": {`{"name":"x","servicePrincipal":null}`, true},
		"servicePrincipal を持つ":    {`{"name":"x","servicePrincipal":"x.amazonaws.com"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := customerRecorder(json.RawMessage(c.item))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, item := range map[string]string{
		"object でない":               `"x"`,
		"null":                     `null`,
		"servicePrincipal が文字列でない": `{"servicePrincipal":1}`,
		"大文字小文字だけが違う欄が、空の欄と同居する": `{"name":"default","servicePrincipal":"","ServicePrincipal":"x.amazonaws.com"}`,
		"大文字小文字だけが違う欄だけを持つ":      `{"name":"default","ServicePrincipal":"x.amazonaws.com"}`,
	} {
		t.Run(name+"なら error", func(t *testing.T) {
			t.Parallel()

			_, err := customerRecorder(json.RawMessage(item))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_slrAbsent(t *testing.T) {
	t.Parallel()

	t.Run("NoSuchEntity なら true で、行を出さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: cliError("NoSuchEntity", "GetRole")})
		s, out := newStage(t, h)

		absent, err := slrAbsent(s)
		require.NoError(t, err)
		assert.True(t, absent)
		assert.Empty(t, out.String())
		assert.Equal(t, []string{slrCall}, h.aws.Calls)
	})

	t.Run("読めれば false", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: {Out: slrTagged}})
		s, _ := newStage(t, h)

		absent, err := slrAbsent(s)
		require.NoError(t, err)
		assert.False(t, absent)
	})

	t.Run("NoSuchEntity でない拒否は、診断の行を出して読めない応答にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: cliError("AccessDenied", "GetRole")})
		s, out := newStage(t, h)

		_, err := slrAbsent(s)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Contains(t, out.String(), "Config の service-linked role を読めない")
		assert.Contains(t, out.String(), "AccessDenied")
		assertPublic(t, out.String())
	})

	t.Run("aws CLI の応答でない失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{slrCall: {Err: replica.ErrAWS}})
		s, _ := newStage(t, h)

		_, err := slrAbsent(s)
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}
