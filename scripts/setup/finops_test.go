package main

import (
	"bytes"
	"maps"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	getMonitors           = "ce get-anomaly-monitors"
	getSubscriptions      = "ce get-anomaly-subscriptions"
	finopsTopicARN        = "arn:aws:sns:ap-northeast-1:111111111111:tabp-dev-ops-notification"
	getFinopsTopic        = "sns get-topic-attributes --topic-arn " + finopsTopicARN
	finopsMonitorARN      = "arn:aws:ce::111111111111:anomalymonitor/6f1a2b3c-marker-monitor"
	finopsSubscriptionARN = "arn:aws:ce::111111111111:anomalysubscription/9e8d7c6b-marker-subscription"
	noMonitors            = `{"AnomalyMonitors":[]}`
	noSubscriptions       = `{"AnomalySubscriptions":[]}`
)

func topicAttributes(arn string) awsResult {
	return ok(`{"Attributes":{"TopicArn":"` + arn + `","DisplayName":"marker-display"}}`)
}

func monitorJSON(kind string) string {
	return `{"MonitorArn":"` + finopsMonitorARN + `","MonitorName":"marker-name","MonitorType":"` + kind + `"}`
}

func subscriptionJSON() string {
	return `{"SubscriptionArn":"` + finopsSubscriptionARN + `","SubscriptionName":"marker-name","MonitorArnList":["` + finopsMonitorARN + `"]}`
}

// finopsWorld は、dev のアカウントに ops-notification の Topic が在り、anomaly monitor も subscription も無い世界に、over を重ねる。
func finopsWorld(t *testing.T, over map[string]awsResult) *fakeAWS {
	t.Helper()

	m := callerResult("111111111111", roleCaller)
	m[getFinopsTopic] = topicAttributes(finopsTopicARN)
	m[getMonitors] = ok(noMonitors)
	m[getSubscriptions] = ok(noSubscriptions)
	maps.Copy(m, over)

	return newFakeAWS(t, m)
}

// assertNoIdentifiers は、出力と error の文に、12桁の数字・ARN・Topic と monitor の名前が現れないことを見る。
func assertNoIdentifiers(t *testing.T, out string, err error) {
	t.Helper()

	text := out
	if err != nil {
		text += "\n" + err.Error()
	}

	assert.NotRegexp(t, regexp.MustCompile(`[0-9]{12}`), text)

	for _, s := range []string{"arn:", "tabp-dev-ops-notification", "marker"} {
		assert.NotContains(t, text, s)
	}
}

func Test_checkFinopsAnomalyPreflight(t *testing.T) {
	t.Parallel()

	t.Run("Topic が在り、monitor も subscription も空の配列なら通し、Cost Explorer を us-east-1 で読む", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, nil)
		require.NoError(t, checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(f), &out))
		assert.Contains(t, out.String(), "✅ 資格情報のアカウントに env dev の ops-notification の Topic が在る")
		assert.Contains(t, out.String(), "✅ anomaly monitor が無い（今: 0 件）")
		assert.Contains(t, out.String(), "✅ anomaly subscription が無い（今: 0 件）")
		assert.Equal(t, []string{"sts get-caller-identity", getFinopsTopic, getMonitors, getSubscriptions}, f.joined())
		assert.Equal(t, testRegion, lastRegion(f.calls[1]))
		assert.Equal(t, costRegion, lastRegion(f.calls[2]))
		assert.Equal(t, costRegion, lastRegion(f.calls[3]))
		assertNoIdentifiers(t, out.String(), nil)
	})

	found := map[string]struct {
		over map[string]awsResult
		want []string
	}{
		"AWS managed の monitor が1件在れば NG": {
			map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `]}`)},
			[]string{"❌ anomaly monitor が無い（今: 1 件。DIMENSIONAL 1・CUSTOM 0）", "✅ anomaly subscription が無い（今: 0 件）"},
		},
		"CUSTOM の monitor だけが在っても NG": {
			map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("CUSTOM") + `]}`)},
			[]string{"❌ anomaly monitor が無い（今: 1 件。DIMENSIONAL 0・CUSTOM 1）"},
		},
		"subscription だけが在っても NG": {
			map[string]awsResult{getSubscriptions: ok(`{"AnomalySubscriptions":[` + subscriptionJSON() + `]}`)},
			[]string{"✅ anomaly monitor が無い（今: 0 件）", "❌ anomaly subscription が無い（今: 1 件）"},
		},
	}

	for name, tc := range found {
		t.Run(name+"を出して errNG", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(finopsWorld(t, tc.over)), &out)
			require.ErrorIs(t, err, errNG)

			for _, w := range tc.want {
				assert.Contains(t, out.String(), w)
			}

			assertNoIdentifiers(t, out.String(), err)
		})
	}

	t.Run("Topic が無いアカウントなら NG を出して errNG で、Cost Explorer を読まない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{getFinopsTopic: fail(t, "An error occurred (NotFound) when calling the GetTopicAttributes operation: Topic does not exist")})
		err := checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ 資格情報のアカウントに env dev の ops-notification の Topic が在る")
		assert.NotContains(t, out.String(), "✅")
		assert.NotContains(t, f.ops(), getMonitors)
		assert.NotContains(t, f.ops(), getSubscriptions)
		assertNoIdentifiers(t, out.String(), err)
	})

	denied := func(operation string) string {
		return "An error occurred (AccessDeniedException) when calling the " + operation + " operation: User: arn:aws:sts::111111111111:assumed-role/marker/s is not authorized"
	}

	unreadable := map[string]struct {
		over map[string]awsResult
		want error
	}{
		"資格情報が期限切れ": {
			map[string]awsResult{"sts get-caller-identity": fail(t, "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: arn:aws:sts::111111111111:assumed-role/marker/s expired")}, errAWSFailed,
		},
		"資格情報の ARN を読めない":     {callerResult("111111111111", "x"), errAWSResponse},
		"Topic の読みが拒まれた":      {map[string]awsResult{getFinopsTopic: fail(t, denied("GetTopicAttributes"))}, errAWSFailed},
		"Topic の応答が空の object": {map[string]awsResult{getFinopsTopic: ok(`{}`)}, errAWSResponse},
		"Topic の応答が別の Topic": {
			map[string]awsResult{getFinopsTopic: topicAttributes("arn:aws:sns:ap-northeast-1:111111111111:other")}, errAWSResponse,
		},
		"monitor の読みが拒まれた":                   {map[string]awsResult{getMonitors: fail(t, denied("GetAnomalyMonitors"))}, errAWSFailed},
		"monitor は空で subscription の読みだけ拒まれた": {map[string]awsResult{getSubscriptions: fail(t, denied("GetAnomalySubscriptions"))}, errAWSFailed},
		"monitor の field が無い":                {map[string]awsResult{getMonitors: ok(`{}`)}, errAWSResponse},
		"monitor の field が null":             {map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":null}`)}, errAWSResponse},
		"monitor の field が配列でない":             {map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":{}}`)}, errAWSResponse},
		"monitor の ARN が欠けた項目": {
			map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[{"MonitorType":"CUSTOM"}]}`)}, errAWSResponse,
		},
		"monitor の型が知らない値": {
			map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("OTHER") + `]}`)}, errAWSResponse,
		},
		"subscription の field が無い":    {map[string]awsResult{getSubscriptions: ok(`{}`)}, errAWSResponse},
		"subscription の field が null": {map[string]awsResult{getSubscriptions: ok(`{"AnomalySubscriptions":null}`)}, errAWSResponse},
		"subscription の ARN が欠けた項目": {
			map[string]awsResult{getSubscriptions: ok(`{"AnomalySubscriptions":[{"SubscriptionName":"marker-name"}]}`)}, errAWSResponse,
		},
	}

	for name, tc := range unreadable {
		t.Run(name+"なら、確認の行を1つも出さずに失敗する", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(finopsWorld(t, tc.over)), &out)
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, errNG)
			assert.NotContains(t, out.String(), "✅")
			assert.NotContains(t, out.String(), "❌")
			assertNoIdentifiers(t, out.String(), err)
		})
	}

	t.Run("2頁めにだけ monitor が在れば、続きを読んで NG を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getMonitors:                           ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
			getMonitors + " --next-page-token t1": ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `]}`),
		})
		err := checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ anomaly monitor が無い（今: 1 件。DIMENSIONAL 1・CUSTOM 0）")
	})

	t.Run("続きの token が同じ値を繰り返せば、数えずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getSubscriptions: ok(`{"AnomalySubscriptions":[],"NextPageToken":"t1"}`),
			getSubscriptions + " --next-page-token t1": ok(`{"AnomalySubscriptions":[],"NextPageToken":"t1"}`),
		})
		require.ErrorIs(t, checkFinopsAnomalyPreflight(opsOptions(opsFiles()), testClient(f), &out), errAWSResponse)
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("admin は aws を起動せずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := opsOptions(opsFiles())
		o.env = managementEnv
		require.ErrorIs(t, checkFinopsAnomalyPreflight(o, testClient(f), &bytes.Buffer{}), errPrecondition)
		assert.Empty(t, f.calls)
	})

	t.Run("宣言が許さない env は aws を起動せずに errEnvName", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := opsOptions(opsFiles())
		o.env = "nope"
		require.ErrorIs(t, checkFinopsAnomalyPreflight(o, testClient(f), &bytes.Buffer{}), errEnvName)
		assert.Empty(t, f.calls)
	})

	t.Run("Topic の名前の宣言を読めなければ aws を起動せずに失敗する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		files := opsFiles()
		delete(files, testUsecase+"/"+opsMainFile)
		require.Error(t, checkFinopsAnomalyPreflight(opsOptions(files), testClient(f), &bytes.Buffer{}))
		assert.Empty(t, f.calls)
	})
}

func Test_anomalyItems(t *testing.T) {
	t.Parallel()

	t.Run("頁をまたいで項目を集め、続きの token を渡す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getMonitors:                           ok(`{"AnomalyMonitors":[` + monitorJSON("CUSTOM") + `],"NextPageToken":"t1"}`),
			getMonitors + " --next-page-token t1": ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `]}`),
		})
		got, err := anomalyItems(testClient(f), "get-anomaly-monitors", "AnomalyMonitors")
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{getMonitors, getMonitors + " --next-page-token t1"}, f.joined())
	})

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getMonitors: fail(t, "An error occurred (AccessDeniedException) when calling the GetAnomalyMonitors operation: arn:aws:iam::111111111111:role/marker"),
		})
		_, err := anomalyItems(testClient(f), "get-anomaly-monitors", "AnomalyMonitors")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDeniedException")
		assert.False(t, strings.Contains(err.Error(), "111111111111") || strings.Contains(err.Error(), "marker"))
	})
}

func Test_anomalyMonitorCounts(t *testing.T) {
	t.Parallel()

	t.Run("MonitorType ごとに数える", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `,` + monitorJSON("CUSTOM") + `,` + monitorJSON("CUSTOM") + `]}`),
		})
		managed, custom, err := anomalyMonitorCounts(testClient(f))
		require.NoError(t, err)
		assert.Equal(t, 1, managed)
		assert.Equal(t, 2, custom)
	})

	t.Run("空の配列は0件", func(t *testing.T) {
		t.Parallel()

		managed, custom, err := anomalyMonitorCounts(testClient(newFakeAWS(t, map[string]awsResult{getMonitors: ok(noMonitors)})))
		require.NoError(t, err)
		assert.Zero(t, managed+custom)
	})

	broken := map[string]string{
		"MonitorArn の欠けた項目":  `{"AnomalyMonitors":[{"MonitorType":"DIMENSIONAL"}]}`,
		"MonitorType の欠けた項目": `{"AnomalyMonitors":[{"MonitorArn":"` + finopsMonitorARN + `"}]}`,
		"知らない MonitorType":   `{"AnomalyMonitors":[` + monitorJSON("OTHER") + `]}`,
		"object でない項目":       `{"AnomalyMonitors":["x"]}`,
	}

	for name, body := range broken {
		t.Run(name+"は数えずに errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := anomalyMonitorCounts(testClient(newFakeAWS(t, map[string]awsResult{getMonitors: ok(body)})))
			require.ErrorIs(t, err, errAWSResponse)
			assertNoIdentifiers(t, "", err)
		})
	}
}

func Test_anomalySubscriptionCount(t *testing.T) {
	t.Parallel()

	t.Run("項目の数を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getSubscriptions: ok(`{"AnomalySubscriptions":[` + subscriptionJSON() + `,` + subscriptionJSON() + `]}`),
		})
		got, err := anomalySubscriptionCount(testClient(f))
		require.NoError(t, err)
		assert.Equal(t, 2, got)
	})

	t.Run("空の配列は0件", func(t *testing.T) {
		t.Parallel()

		got, err := anomalySubscriptionCount(testClient(newFakeAWS(t, map[string]awsResult{getSubscriptions: ok(noSubscriptions)})))
		require.NoError(t, err)
		assert.Zero(t, got)
	})

	t.Run("SubscriptionArn の欠けた項目は数えずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getSubscriptions: ok(`{"AnomalySubscriptions":[{}]}`)})
		_, err := anomalySubscriptionCount(testClient(f))
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_hasOpsTopic(t *testing.T) {
	t.Parallel()

	shape := opsShape{topics: []opsTopic{{"tabp-dev-ops-notification", testRegion}}}

	t.Run("資格情報のアカウントと partition と -region で Topic の ARN を組んで読む", func(t *testing.T) {
		t.Parallel()

		arn := "arn:aws-cn:sns:ap-northeast-1:222222222222:tabp-dev-ops-notification"
		m := callerResult("222222222222", "arn:aws-cn:sts::222222222222:assumed-role/r/s")
		m["sns get-topic-attributes --topic-arn "+arn] = topicAttributes(arn)
		f := newFakeAWS(t, m)

		found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), shape)
		require.NoError(t, err)
		assert.True(t, found)
	})

	t.Run("NotFound なら無い", func(t *testing.T) {
		t.Parallel()

		f := finopsWorld(t, map[string]awsResult{getFinopsTopic: fail(t, "An error occurred (NotFound) when calling the GetTopicAttributes operation: x")})
		found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), shape)
		require.NoError(t, err)
		assert.False(t, found)
	})

	failures := map[string]struct {
		result awsResult
		want   error
	}{
		"拒否は無いに数えない": {
			fail(t, "An error occurred (AuthorizationError) when calling the GetTopicAttributes operation: arn:aws:sns:ap-northeast-1:111111111111:marker"), errAWSFailed,
		},
		"TopicArn の無い応答": {ok(`{"Attributes":{}}`), errAWSResponse},
		"別の Topic の応答":   {topicAttributes(finopsTopicARN + "-us-east-1"), errAWSResponse},
	}

	for name, tc := range failures {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := finopsWorld(t, map[string]awsResult{getFinopsTopic: tc.result})
			found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), shape)
			require.ErrorIs(t, err, tc.want)
			assert.False(t, found)
			assertNoIdentifiers(t, "", err)
		})
	}
}
