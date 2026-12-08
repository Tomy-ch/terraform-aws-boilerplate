package main

import (
	"bytes"
	"encoding/json"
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
	// 式は、実装の定数を参照せずに字面で持つ（式を変えると、偽の aws が応答を引けずにテストが落ちる）。
	wantBudgetsQuery = "{Budgets: Budgets, NextToken: NextToken}"
	getBudgets       = "budgets describe-budgets --account-id 111111111111 --no-paginate --query " + wantBudgetsQuery
	noBudgets        = `{"Budgets":null,"NextToken":null}`
)

func topicAttributes(arn string) awsResult {
	return ok(`{"Attributes":{"TopicArn":"` + arn + `","DisplayName":"marker-display"}}`)
}

func monitorJSON(kind string) string {
	return `{"MonitorArn":"` + finopsMonitorARN + `","MonitorName":"marker-name","MonitorType":"` + kind + `"}`
}

func budgetJSON() string {
	return `{"BudgetName":"marker-budget","BudgetType":"COST","TimeUnit":"MONTHLY"}`
}

func subscriptionJSON() string {
	return `{"SubscriptionArn":"` + finopsSubscriptionARN + `","SubscriptionName":"marker-name","MonitorArnList":["` + finopsMonitorARN + `"]}`
}

// finopsWorld は、dev のアカウントに ops-notification の Topic が在り、anomaly monitor も subscription も予算も無い世界に、over を重ねる。
func finopsWorld(t *testing.T, over map[string]awsResult) *fakeAWS {
	t.Helper()

	m := callerResult("111111111111", roleCaller)
	m[getFinopsTopic] = topicAttributes(finopsTopicARN)
	m[getMonitors] = ok(noMonitors)
	m[getSubscriptions] = ok(noSubscriptions)
	m[getBudgets] = ok(noBudgets)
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

func Test_checkFinopsPreflight(t *testing.T) {
	t.Parallel()

	t.Run("Topic が在り、monitor も subscription も予算も無ければ通し、Cost Explorer と Budgets を us-east-1 で読む", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, nil)
		require.NoError(t, checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out))
		assert.Contains(t, out.String(), "✅ 資格情報のアカウントに env dev の ops-notification の Topic が在る")
		assert.Contains(t, out.String(), "✅ anomaly monitor が無い（今: 0 件）")
		assert.Contains(t, out.String(), "✅ anomaly subscription が無い（今: 0 件）")
		assert.Contains(t, out.String(), "✅ 予算が無い（今: 0 件）")
		assert.Equal(t, []string{"sts get-caller-identity", getFinopsTopic, getMonitors, getSubscriptions, getBudgets}, f.joined())
		assert.Equal(t, testRegion, lastRegion(f.calls[1]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[2]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[3]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[4]))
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
		"予算だけが在っても NG": {
			map[string]awsResult{getBudgets: ok(`{"Budgets":[` + budgetJSON() + `,` + budgetJSON() + `]}`)},
			[]string{"✅ anomaly subscription が無い（今: 0 件）", "❌ 予算が無い（今: 2 件）"},
		},
	}

	for name, tc := range found {
		t.Run(name+"を出して errNG", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(finopsWorld(t, tc.over)), &out)
			require.ErrorIs(t, err, errNG)

			for _, w := range tc.want {
				assert.Contains(t, out.String(), w)
			}

			assertNoIdentifiers(t, out.String(), err)
		})
	}

	t.Run("Topic が無いアカウントなら NG を出して errNG で、Cost Explorer と Budgets を読まない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{getFinopsTopic: fail(t, "An error occurred (NotFound) when calling the GetTopicAttributes operation: Topic does not exist")})
		err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ 資格情報のアカウントに env dev の ops-notification の Topic が在る")
		assert.NotContains(t, out.String(), "✅")
		assert.NotContains(t, f.ops(), getMonitors)
		assert.NotContains(t, f.ops(), getSubscriptions)
		assert.NotContains(t, f.ops(), "budgets describe-budgets")
		assertNoIdentifiers(t, out.String(), err)
	})

	empty := map[string]string{
		"射影が一覧と token を null にした応答": `{"Budgets":null,"NextToken":null}`,
		"空の配列で token の key の無い応答":   `{"Budgets":[]}`,
	}

	for name, body := range empty {
		t.Run("予算の応答が"+name+"なら、0件として通す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := finopsWorld(t, map[string]awsResult{getBudgets: ok(body)})
			require.NoError(t, checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out))
			assert.Contains(t, out.String(), "✅ 予算が無い（今: 0 件）")
		})
	}

	t.Run("予算の続きの頁が空の出力なら、0件にせず失敗する", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getBudgets:                      ok(`{"Budgets":null,"NextToken":"t1"}`),
			getBudgets + " --next-token t1": ok(``),
		})
		err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, out.String())
		assert.Equal(t, []string{getBudgets, getBudgets + " --next-token t1"}, f.joined()[4:])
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
		"monitor と subscription は空で予算の読みだけ拒まれた": {map[string]awsResult{getBudgets: fail(t, denied("DescribeBudgets"))}, errAWSFailed},
		"予算の応答が配列":                  {map[string]awsResult{getBudgets: ok(`[]`)}, errAWSResponse},
		"予算の応答が空の出力":                {map[string]awsResult{getBudgets: ok(``)}, errAWSResponse},
		"予算の応答が空の object":           {map[string]awsResult{getBudgets: ok(`{}`)}, errAWSResponse},
		"予算の応答が null":               {map[string]awsResult{getBudgets: ok(`null`)}, errAWSResponse},
		"予算の応答が token だけを持つ":        {map[string]awsResult{getBudgets: ok(`{"NextToken":null}`)}, errAWSResponse},
		"予算の field が配列でない":          {map[string]awsResult{getBudgets: ok(`{"Budgets":{}}`)}, errAWSResponse},
		"予算の応答が別の field だけを持つ":      {map[string]awsResult{getBudgets: ok(`{"Budget":[` + budgetJSON() + `]}`)}, errAWSResponse},
		"予算の field が偽の値":            {map[string]awsResult{getBudgets: ok(`{"Budgets":false,"NextToken":null}`)}, errAWSResponse},
		"予算の続きの token が偽の値":         {map[string]awsResult{getBudgets: ok(`{"Budgets":null,"NextToken":false}`)}, errAWSResponse},
		"monitor の続きの token が null": {map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[],"NextPageToken":null}`)}, errAWSResponse},
		"予算の名前が欠けた項目":               {map[string]awsResult{getBudgets: ok(`{"Budgets":[{"BudgetType":"COST"}]}`)}, errAWSResponse},
		"予算の続きの token が文字列でない":      {map[string]awsResult{getBudgets: ok(`{"Budgets":[],"NextToken":7}`)}, errAWSResponse},
		"予算の続きの token が進まない": {
			map[string]awsResult{
				getBudgets:                      ok(`{"Budgets":[],"NextToken":"t1"}`),
				getBudgets + " --next-token t1": ok(`{"Budgets":[],"NextToken":"t1"}`),
			}, errAWSResponse,
		},
	}

	for name, tc := range unreadable {
		t.Run(name+"なら、確認の行を1つも出さずに失敗する", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(finopsWorld(t, tc.over)), &out)
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, errNG)
			assert.Empty(t, out.String())
			assertNoIdentifiers(t, "", err)
		})
	}

	t.Run("2頁めにだけ monitor が在れば、続きを読んで NG を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getMonitors:                           ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
			getMonitors + " --next-page-token t1": ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `]}`),
		})
		err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ anomaly monitor が無い（今: 1 件。DIMENSIONAL 1・CUSTOM 0）")
	})

	t.Run("2頁めにだけ subscription が在れば、続きを読んで NG を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getSubscriptions: ok(`{"AnomalySubscriptions":[],"NextPageToken":"t1"}`),
			getSubscriptions + " --next-page-token t1": ok(`{"AnomalySubscriptions":[` + subscriptionJSON() + `]}`),
		})
		err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ anomaly subscription が無い（今: 1 件）")
		assertNoIdentifiers(t, out.String(), err)
	})

	t.Run("2頁めにだけ予算が在れば、続きを読んで NG を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getBudgets:                      ok(`{"Budgets":[],"NextToken":"t1"}`),
			getBudgets + " --next-token t1": ok(`{"Budgets":[` + budgetJSON() + `],"NextToken":null}`),
		})
		err := checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ 予算が無い（今: 1 件）")
		assertNoIdentifiers(t, out.String(), err)
	})

	t.Run("monitor と subscription と予算がともに在れば、Topic の行に続けてすべての NG を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := finopsWorld(t, map[string]awsResult{
			getMonitors:      ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `,` + monitorJSON("CUSTOM") + `]}`),
			getSubscriptions: ok(`{"AnomalySubscriptions":[` + subscriptionJSON() + `]}`),
			getBudgets:       ok(`{"Budgets":[` + budgetJSON() + `]}`),
		})
		require.ErrorIs(t, checkFinopsPreflight(opsOptions(opsFiles()), testClient(f), &out), errNG)
		assert.Equal(t, []string{
			"# env dev のアカウントの、finops を配線する前の予算と anomaly monitor と subscription の確認",
			"✅ 資格情報のアカウントに env dev の ops-notification の Topic が在る（無ければ、別のアカウントを見ている）",
			"❌ anomaly monitor が無い（今: 2 件。DIMENSIONAL 1・CUSTOM 1）",
			"❌ anomaly subscription が無い（今: 1 件）",
			"❌ 予算が無い（今: 1 件）",
		}, strings.Split(strings.TrimSpace(out.String()), "\n"))
	})

	t.Run("宣言の Topic の名前と -region を変えると、Topic の照会先も変わる", func(t *testing.T) {
		t.Parallel()

		files := opsFiles()
		files[testUsecase+"/"+opsMainFile] = strings.Replace(opsMainTF, "-ops-notification\"", "-alerts\"", 1)

		arn := "arn:aws:sns:eu-west-1:111111111111:tabp-stg-alerts"
		m := callerResult("111111111111", roleCaller)
		m["sns get-topic-attributes --topic-arn "+arn] = topicAttributes(arn)
		m[getMonitors] = ok(noMonitors)
		m[getSubscriptions] = ok(noSubscriptions)
		m[getBudgets] = ok(noBudgets)
		f := newFakeAWS(t, m)

		o := opsOptions(files)
		o.env = "stg"
		o.region = "eu-west-1"

		var out bytes.Buffer

		require.NoError(t, checkFinopsPreflight(o, &client{aws: f.fn(), region: "eu-west-1"}, &out))
		assert.Equal(t, "eu-west-1", lastRegion(f.calls[1]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[2]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[3]))
		assert.Equal(t, "us-east-1", lastRegion(f.calls[4]))
		assert.Contains(t, out.String(), "✅ 資格情報のアカウントに env stg の ops-notification の Topic が在る")
	})

	t.Run("admin は aws を起動せずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := opsOptions(opsFiles())
		o.env = managementEnv
		require.ErrorIs(t, checkFinopsPreflight(o, testClient(f), &bytes.Buffer{}), errPrecondition)
		assert.Empty(t, f.calls)
	})

	t.Run("宣言が許さない env は aws を起動せずに errEnvName", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := opsOptions(opsFiles())
		o.env = "nope"
		require.ErrorIs(t, checkFinopsPreflight(o, testClient(f), &bytes.Buffer{}), errEnvName)
		assert.Empty(t, f.calls)
	})

	t.Run("Topic の名前の宣言を読めなければ aws を起動せずに失敗する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		files := opsFiles()
		delete(files, testUsecase+"/"+opsMainFile)
		require.ErrorIs(t, checkFinopsPreflight(opsOptions(files), testClient(f), &bytes.Buffer{}), errHCL)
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
		assert.Equal(t, []json.RawMessage{json.RawMessage(monitorJSON("CUSTOM")), json.RawMessage(monitorJSON("DIMENSIONAL"))}, got)
		assert.Equal(t, []string{getMonitors, getMonitors + " --next-page-token t1"}, f.joined())
	})

	t.Run("token が進み続ける間は読み続け、空の token で終える", func(t *testing.T) {
		t.Parallel()

		item := func(n string) string {
			return `{"MonitorArn":"` + finopsMonitorARN + `-` + n + `","MonitorType":"CUSTOM"}`
		}
		page := func(n, next string) awsResult {
			return ok(`{"AnomalyMonitors":[` + item(n) + `],"NextPageToken":"` + next + `"}`)
		}

		f := newFakeAWS(t, nil)
		f.seq = map[string][]awsResult{
			getMonitors:                           {page("1", "t1")},
			getMonitors + " --next-page-token t1": {page("2", "t2")},
			getMonitors + " --next-page-token t2": {page("3", "t3")},
			getMonitors + " --next-page-token t3": {page("4", "")},
		}
		got, err := anomalyItems(testClient(f), "get-anomaly-monitors", "AnomalyMonitors")
		require.NoError(t, err)
		assert.Equal(t, []json.RawMessage{
			json.RawMessage(item("1")), json.RawMessage(item("2")), json.RawMessage(item("3")), json.RawMessage(item("4")),
		}, got)
		assert.Equal(t, []string{
			getMonitors, getMonitors + " --next-page-token t1", getMonitors + " --next-page-token t2", getMonitors + " --next-page-token t3",
		}, f.joined())
	})

	broken := map[string]struct {
		responses map[string]awsResult
		want      error
		calls     []string
	}{
		"続きの token が文字列でなければ、1頁めの項目を返さない": {
			map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("CUSTOM") + `],"NextPageToken":7}`)},
			errAWSResponse, []string{getMonitors},
		},
		"2頁めの読みが拒まれたら、1頁めの項目を返さない": {
			map[string]awsResult{
				getMonitors:                           ok(`{"AnomalyMonitors":[` + monitorJSON("CUSTOM") + `],"NextPageToken":"t1"}`),
				getMonitors + " --next-page-token t1": fail(t, "An error occurred (ThrottlingException) when calling the GetAnomalyMonitors operation: x"),
			},
			errAWSFailed, []string{getMonitors, getMonitors + " --next-page-token t1"},
		},
		"続きの token が同じ値を繰り返せば、そこで止める": {
			map[string]awsResult{
				getMonitors:                           ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
				getMonitors + " --next-page-token t1": ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
			},
			errAWSResponse, []string{getMonitors, getMonitors + " --next-page-token t1"},
		},
		"続きの token が前の値へ戻れば、そこで止める": {
			map[string]awsResult{
				getMonitors:                           ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
				getMonitors + " --next-page-token t1": ok(`{"AnomalyMonitors":[],"NextPageToken":"t2"}`),
				getMonitors + " --next-page-token t2": ok(`{"AnomalyMonitors":[],"NextPageToken":"t1"}`),
			},
			errAWSResponse, []string{getMonitors, getMonitors + " --next-page-token t1", getMonitors + " --next-page-token t2"},
		},
	}

	for name, tc := range broken {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			f.seq = map[string][]awsResult{}

			for k, r := range tc.responses {
				f.seq[k] = []awsResult{r}
			}

			got, err := anomalyItems(testClient(f), "get-anomaly-monitors", "AnomalyMonitors")
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, got)
			assert.Equal(t, tc.calls, f.joined())
			assertNoIdentifiers(t, "", err)
		})
	}

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getMonitors: fail(t, "An error occurred (AccessDeniedException) when calling the GetAnomalyMonitors operation: arn:aws:iam::111111111111:role/marker"),
		})
		_, err := anomalyItems(testClient(f), "get-anomaly-monitors", "AnomalyMonitors")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDeniedException")
		assert.Contains(t, err.Error(), "ce get-anomaly-monitors")
		assert.False(t, strings.Contains(err.Error(), "111111111111") || strings.Contains(err.Error(), "marker"))
	})
}

func Test_pagedItems(t *testing.T) {
	t.Parallel()

	budgets := pagedList{
		args:  []string{"budgets", "describe-budgets", "--account-id", "111111111111", "--no-paginate", "--query", wantBudgetsQuery},
		field: "Budgets", nextFlag: "--next-token", nextField: "NextToken", nullable: true,
	}
	strict := budgets
	strict.nullable = false

	t.Run("args に続きの token を足して次の頁を読み、項目を集め、costRegion で起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getBudgets:                      ok(`{"Budgets":null,"NextToken":"t1"}`),
			getBudgets + " --next-token t1": ok(`{"Budgets":[` + budgetJSON() + `],"NextToken":null}`),
		})
		got, err := pagedItems(testClient(f), budgets)
		require.NoError(t, err)
		assert.Equal(t, []json.RawMessage{json.RawMessage(budgetJSON())}, got)
		assert.Equal(t, []string{getBudgets, getBudgets + " --next-token t1"}, f.joined())
		assert.Equal(t, costRegion, lastRegion(f.calls[0]))
		assert.Equal(t, costRegion, lastRegion(f.calls[1]))
	})

	t.Run("nullable の一覧は、最後の頁の field と token が null でも、先の頁の項目を保つ", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getBudgets:                      ok(`{"Budgets":[` + budgetJSON() + `],"NextToken":"t1"}`),
			getBudgets + " --next-token t1": ok(`{"Budgets":null,"NextToken":null}`),
		})
		got, err := pagedItems(testClient(f), budgets)
		require.NoError(t, err)
		assert.Equal(t, []json.RawMessage{json.RawMessage(budgetJSON())}, got)
		assert.Equal(t, []string{getBudgets, getBudgets + " --next-token t1"}, f.joined())
	})

	t.Run("nullable の一覧は、field と token がともに null の頁を、0件の最終の頁として読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getBudgets: ok(` {"Budgets": null, "NextToken": null} `)})
		got, err := pagedItems(testClient(f), budgets)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Equal(t, []string{getBudgets}, f.joined())
	})

	nulls := map[string]string{
		"field の null": `{"Budgets":null,"NextToken":""}`,
		"token の null": `{"Budgets":[],"NextToken":null}`,
	}

	for name, body := range nulls {
		t.Run("nullable でない一覧は、"+name+"を errAWSResponse にする", func(t *testing.T) {
			t.Parallel()

			got, err := pagedItems(testClient(newFakeAWS(t, map[string]awsResult{getBudgets: ok(body)})), strict)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Empty(t, got)
		})
	}

	broken := map[string]string{
		"空の出力":             ``,
		"空の object":        `{}`,
		"null":             `null`,
		"object でない応答":     `[]`,
		"token だけを持つ応答":    `{"NextToken":null}`,
		"別の field を持つ応答":   `{"Budget":[],"NextToken":null}`,
		"field が偽の値":       `{"Budgets":false,"NextToken":null}`,
		"field が文字列の null": `{"Budgets":"null","NextToken":null}`,
		"field が配列でない":     `{"Budgets":{},"NextToken":null}`,
		"token が文字列でない":    `{"Budgets":null,"NextToken":{}}`,
		"token が偽の値":       `{"Budgets":null,"NextToken":false}`,
	}

	for name, body := range broken {
		t.Run("nullable の一覧でも、"+name+"は0件にせず errAWSResponse", func(t *testing.T) {
			t.Parallel()

			got, err := pagedItems(testClient(newFakeAWS(t, map[string]awsResult{getBudgets: ok(body)})), budgets)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Empty(t, got)
		})
	}

	t.Run("field の無い応答の診断は、操作と field の名前を出す", func(t *testing.T) {
		t.Parallel()

		_, err := pagedItems(testClient(newFakeAWS(t, map[string]awsResult{getBudgets: ok(`{"NextToken":null}`)})), budgets)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "budgets describe-budgets: Budgets の一覧がありません")
	})

	t.Run("読みの失敗は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			getBudgets: fail(t, "An error occurred (AccessDeniedException) when calling the DescribeBudgets operation: arn:aws:iam::111111111111:role/marker"),
		})
		_, err := pagedItems(testClient(f), budgets)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws budgets describe-budgets: AccessDeniedException（DescribeBudgets）")
		assertNoIdentifiers(t, "", err)
	})
}

func Test_isJSONNull(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		raw  string
		want bool
	}{
		"null":          {`null`, true},
		"前後に空白の在る null": {" null\n", true},
		"文字列の null":     {`"null"`, false},
		"空の配列":          {`[]`, false},
		"偽の値":           {`false`, false},
		"空":             {``, false},
		"途中で切れた null":   {`nul`, false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, isJSONNull(json.RawMessage(tc.raw)))
		})
	}
}

func Test_budgetCount(t *testing.T) {
	t.Parallel()

	t.Run("渡したアカウントの予算を、CLI の続き読みを止めて読み、項目の数を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"budgets describe-budgets --account-id 222222222222 --no-paginate --query " + wantBudgetsQuery: ok(`{"Budgets":[` + budgetJSON() + `,` + budgetJSON() + `]}`),
		})
		n, err := budgetCount(testClient(f), "222222222222")
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		require.Len(t, f.calls, 1)
		assert.Equal(t, []string{"budgets", "describe-budgets", "--account-id", "222222222222", "--no-paginate", "--query", wantBudgetsQuery}, f.calls[0][:7])
	})

	zero := map[string]string{"射影が null にした一覧": noBudgets, "空の配列": `{"Budgets":[],"NextToken":null}`}

	for name, body := range zero {
		t.Run(name+"は0件", func(t *testing.T) {
			t.Parallel()

			n, err := budgetCount(testClient(newFakeAWS(t, map[string]awsResult{getBudgets: ok(body)})), "111111111111")
			require.NoError(t, err)
			assert.Zero(t, n)
		})
	}

	broken := map[string]string{
		"BudgetName の欠けた項目": `{"Budgets":[{"BudgetType":"COST"}]}`,
		"BudgetName が空の項目":  `{"Budgets":[{"BudgetName":""}]}`,
		"object でない項目":      `{"Budgets":["x"]}`,
		"field が偽の値":        `{"Budgets":false,"NextToken":null}`,
		"空の出力":              ``,
		"空の object":         `{}`,
	}

	for name, body := range broken {
		t.Run(name+"は数えずに errAWSResponse", func(t *testing.T) {
			t.Parallel()

			n, err := budgetCount(testClient(newFakeAWS(t, map[string]awsResult{getBudgets: ok(body)})), "111111111111")
			require.ErrorIs(t, err, errAWSResponse)
			assert.Zero(t, n)
			assertNoIdentifiers(t, "", err)
		})
	}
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
		assert.Zero(t, managed)
		assert.Zero(t, custom)
	})

	broken := map[string]string{
		"MonitorArn の欠けた項目":  `{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `,{"MonitorType":"DIMENSIONAL"}]}`,
		"MonitorType の欠けた項目": `{"AnomalyMonitors":[{"MonitorArn":"` + finopsMonitorARN + `"}]}`,
		"知らない MonitorType":   `{"AnomalyMonitors":[` + monitorJSON("OTHER") + `]}`,
		"object でない項目":       `{"AnomalyMonitors":["x"]}`,
	}

	for name, body := range broken {
		t.Run(name+"は数えずに errAWSResponse", func(t *testing.T) {
			t.Parallel()

			managed, custom, err := anomalyMonitorCounts(testClient(newFakeAWS(t, map[string]awsResult{getMonitors: ok(body)})))
			require.ErrorIs(t, err, errAWSResponse)
			assert.Zero(t, managed)
			assert.Zero(t, custom)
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

		f := newFakeAWS(t, map[string]awsResult{getSubscriptions: ok(`{"AnomalySubscriptions":[` + subscriptionJSON() + `,{}]}`)})
		got, err := anomalySubscriptionCount(testClient(f))
		require.ErrorIs(t, err, errAWSResponse)
		assert.Zero(t, got)
		assertNoIdentifiers(t, "", err)
	})
}

func Test_hasOpsTopic(t *testing.T) {
	t.Parallel()

	shape := opsShape{topics: []opsTopic{{"tabp-dev-ops-notification", testRegion}}}
	caller := auditCaller{account: "111111111111", partition: "aws"}

	t.Run("資格情報のアカウントと partition と -region で Topic の ARN を組んで読む", func(t *testing.T) {
		t.Parallel()

		arn := "arn:aws-cn:sns:ap-northeast-1:222222222222:tabp-dev-ops-notification"
		m := callerResult("222222222222", "arn:aws-cn:sts::222222222222:assumed-role/r/s")
		m["sns get-topic-attributes --topic-arn "+arn] = topicAttributes(arn)
		f := newFakeAWS(t, m)
		caller := auditCaller{account: "222222222222", partition: "aws-cn"}

		found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), caller, shape)
		require.NoError(t, err)
		assert.True(t, found)
	})

	t.Run("NotFound なら無い", func(t *testing.T) {
		t.Parallel()

		f := finopsWorld(t, map[string]awsResult{getFinopsTopic: fail(t, "An error occurred (NotFound) when calling the GetTopicAttributes operation: x")})
		found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), caller, shape)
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
			found, err := hasOpsTopic(opsOptions(opsFiles()), testClient(f), caller, shape)
			require.ErrorIs(t, err, tc.want)
			assert.False(t, found)
			assertNoIdentifiers(t, "", err)
		})
	}
}

func Test_execute_finopsPreflight(t *testing.T) {
	t.Parallel()

	deniedMonitors := "An error occurred (AccessDeniedException) when calling the GetAnomalyMonitors operation: User: arn:aws:sts::111111111111:assumed-role/marker/s is not authorized"

	cases := map[string]struct {
		over map[string]awsResult
		code int
		want string
	}{
		"どれも無ければ 0":      {nil, 0, "✅ 予算が無い（今: 0 件）"},
		"予算が在れば 1":       {map[string]awsResult{getBudgets: ok(`{"Budgets":[` + budgetJSON() + `]}`)}, 1, "❌ 予算が無い（今: 1 件）"},
		"monitor が在れば 1": {map[string]awsResult{getMonitors: ok(`{"AnomalyMonitors":[` + monitorJSON("DIMENSIONAL") + `]}`)}, 1, "❌ anomaly monitor が無い"},
		"一覧を読めなければ 2":    {map[string]awsResult{getMonitors: fail(t, deniedMonitors)}, 2, "❌ aws ce get-anomaly-monitors: AccessDeniedException（GetAnomalyMonitors）: aws の呼び出しが失敗しました\n"},
		"一覧の形が違えば 2":     {map[string]awsResult{getSubscriptions: ok(`{}`)}, 2, "❌ ce get-anomaly-subscriptions: AnomalySubscriptions の一覧がありません: aws の応答を読めません\n"},
	}

	for name, tc := range cases {
		t.Run(name+"で終わり、最終の出力に ID・ARN・名前を出さない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			d := testDeps(finopsWorld(t, tc.over), "", nil)
			d.readFile = readFiles(opsFiles())
			args := []string{"finops-preflight-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "dev"}
			assert.Equal(t, tc.code, execute(args, &out, d))
			assert.Contains(t, out.String(), tc.want)
			assert.NotContains(t, out.String(), "<account>")
			assertNoIdentifiers(t, out.String(), nil)

			if tc.code == 2 {
				assert.Equal(t, tc.want, out.String())
			}
		})
	}
}
