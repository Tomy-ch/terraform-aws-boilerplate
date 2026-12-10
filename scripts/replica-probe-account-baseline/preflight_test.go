package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// preflightCalls は、作る前の段が順に送る要求（宣言の置き場の2つの region、最後に role）。
func preflightCalls() []string {
	var calls []string
	for _, region := range []string{home, other} {
		calls = append(calls, recordersCall(region), channelsCall(region), retentionCall(region))
	}

	return append(calls, slrCall)
}

// preflightResponses は、Config の資源も role も無い sandbox の応答。
func preflightResponses() map[string]replicatest.Result {
	r := map[string]replicatest.Result{slrCall: cliError("NoSuchEntity", "GetRole")}
	for _, region := range []string{home, other} {
		r[recordersCall(region)] = replicatest.Result{Out: noRecorders}
		r[channelsCall(region)] = replicatest.Result{Out: noChannels}
		r[retentionCall(region)] = replicatest.Result{Out: noRetention}
	}

	return r
}

func Test_preflight(t *testing.T) {
	t.Parallel()

	t.Run("記録の無い作る前に、宣言の置き場の region と role を読み、どれも無ければ合格", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, preflightResponses())
		s, out := newStage(t, h)

		require.NoError(t, preflight(s))
		require.NoError(t, s.Report.Result())
		assert.Equal(t, preflightCalls(), h.aws.Calls)
		assert.Equal(t, 7, strings.Count(out.String(), "✅"))
		assertPublic(t, out.String())
	})

	for name, c := range map[string]struct {
		key, out, want string
	}{
		"us-east-1 に前の run の recorder が在る": {recordersCall(other), listOne, "❌ region に利用者の recorder が在る"},
		"home に delivery channel が在る":      {channelsCall(home), channelOK, "❌ region に delivery channel が在る"},
		"us-east-1 に retention が在る":        {retentionCall(other), retention, "❌ region に retention configuration が在る"},
		"tag の無い service-linked role が在る":  {slrCall, `{"Role":{"Arn":"` + slrARN + `"}}`, "❌ Config の service-linked role が在る"},
	} {
		t.Run(name+"なら、ほかも読んだうえで不合格にする", func(t *testing.T) {
			t.Parallel()

			responses := preflightResponses()
			responses[c.key] = replicatest.Result{Out: c.out}

			h := newHarness(t, responses)
			s, out := newStage(t, h)

			require.NoError(t, preflight(s))
			require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
			assert.Contains(t, out.String(), c.want)
			assert.Equal(t, preflightCalls(), h.aws.Calls)
			assertPublic(t, out.String())
		})
	}

	t.Run("複数の残りをすべて報告し、region の行だけに region と数を添える", func(t *testing.T) {
		t.Parallel()

		responses := preflightResponses()
		responses[channelsCall(home)] = replicatest.Result{Out: channelOK}
		responses[retentionCall(other)] = replicatest.Result{Out: retention}
		responses[slrCall] = replicatest.Result{Out: slrTagged}

		h := newHarness(t, responses)
		s, out := newStage(t, h)

		require.NoError(t, preflight(s))
		require.ErrorIs(t, s.Report.Result(), replica.ErrNG)
		assert.Equal(t, preflightCalls(), h.aws.Calls)

		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		ng := map[string]string{}

		for i, l := range lines {
			if strings.HasPrefix(l, "❌") {
				next := ""
				if i+1 < len(lines) && !strings.HasPrefix(lines[i+1], "✅") && !strings.HasPrefix(lines[i+1], "❌") {
					next = lines[i+1]
				}

				ng[l] = next
			}
		}

		require.Len(t, ng, 3, out.String())

		for l, diag := range ng {
			switch {
			case strings.Contains(l, "delivery channel"):
				assert.Contains(t, diag, "region="+home)
				assert.Contains(t, diag, "count=1")
			case strings.Contains(l, "retention"):
				assert.Contains(t, diag, "region="+other)
				assert.Contains(t, diag, "count=1")
			default:
				assert.Equal(t, "❌ Config の service-linked role が在る（前の run の残りか、tag の無い role）", l)
				assert.Empty(t, diag, "role の行は region を持たない")
			}
		}

		assertPublic(t, out.String())
	})

	t.Run("サービスが作った recorder だけなら合格", func(t *testing.T) {
		t.Parallel()

		responses := preflightResponses()
		responses[recordersCall(home)] = replicatest.Result{Out: serviceRecorder}

		h := newHarness(t, responses)
		s, _ := newStage(t, h)

		require.NoError(t, preflight(s))
		require.NoError(t, s.Report.Result())
	})

	t.Run("読めない応答なら、後を読まずに返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{recordersCall(home): {Out: noRecorders}, channelsCall(home): {Out: "x"}})
		s, _ := newStage(t, h)

		require.ErrorIs(t, preflight(s), replica.ErrResponse)
		assert.Equal(t, []string{recordersCall(home), channelsCall(home)}, h.aws.Calls)
	})

	t.Run("role の読み取りが NoSuchEntity でない拒否なら、読めない応答にする", func(t *testing.T) {
		t.Parallel()

		responses := preflightResponses()
		responses[slrCall] = cliError("AccessDenied", "GetRole")

		h := newHarness(t, responses)
		s, _ := newStage(t, h)

		require.ErrorIs(t, preflight(s), replica.ErrResponse)
	})

	t.Run("宣言の置き場が使うリージョンと違えば、何も起動せず読めない記録を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		s, _ := newStage(t, h)
		delete(s.Decl.Kinds, "config-recorder")
		delete(s.Decl.Kinds, "config-delivery-channel")

		require.ErrorIs(t, preflight(s), replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})
}
