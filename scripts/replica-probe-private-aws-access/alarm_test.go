package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// dims は、alarm の次元の要素。
func dims(kv ...string) []map[string]string {
	list := make([]map[string]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		list = append(list, map[string]string{"Name": kv[i], "Value": kv[i+1]})
	}

	return list
}

func Test_declaredAlarm(t *testing.T) {
	t.Parallel()

	t.Run("endpoint 自身の ID と service を次元に持ち、action は有効で、3つの状態の action は Topic だけ", func(t *testing.T) {
		t.Parallel()

		got := declaredAlarm("n", endpoint{ID: endpointIDs["logs"], Service: "com.amazonaws.ap-northeast-1.logs"}, vpcID, topicARN)
		assert.Equal(t, metricAlarm{
			Name: "n", Namespace: "AWS/PrivateLinkEndpoints", Metric: "PacketsDropped", Enabled: true,
			Dimensions: map[string]string{
				"Endpoint Type": "Interface", "Service Name": "com.amazonaws.ap-northeast-1.logs", "VPC Endpoint Id": endpointIDs["logs"], "VPC Id": vpcID,
			},
			Actions: [3][]string{{topicARN}, {topicARN}, {topicARN}},
		}, got)
	})
}

func Test_alarmFaults(t *testing.T) {
	t.Parallel()

	want := declaredAlarm("n", endpoint{ID: endpointIDs["logs"], Service: "com.amazonaws.ap-northeast-1.logs"}, vpcID, topicARN)
	good := func() metricAlarm {
		return declaredAlarm("n", endpoint{ID: endpointIDs["logs"], Service: "com.amazonaws.ap-northeast-1.logs"}, vpcID, topicARN)
	}

	t.Run("宣言どおりなら空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, alarmFaults(good(), want))
	})

	for name, c := range map[string]struct {
		edit func(a *metricAlarm)
		want []string
	}{
		"別の namespace":                     {func(a *metricAlarm) { a.Namespace = "AWS/EC2" }, []string{"metric が AWS/PrivateLinkEndpoints の PacketsDropped でない"}},
		"別の metric":                        {func(a *metricAlarm) { a.Metric = "BytesProcessed" }, []string{"metric が AWS/PrivateLinkEndpoints の PacketsDropped でない"}},
		"別の service の endpoint の ID":       {func(a *metricAlarm) { a.Dimensions["VPC Endpoint Id"] = endpointIDs["ecr.api"] }, []string{"次元 VPC Endpoint Id が、その service の endpoint を指さない"}},
		"別の service の名前":                   {func(a *metricAlarm) { a.Dimensions["Service Name"] = "com.amazonaws.ap-northeast-1.ecr.api" }, []string{"次元 Service Name が、その service の endpoint を指さない"}},
		"別の VPC":                           {func(a *metricAlarm) { a.Dimensions["VPC Id"] = otherVPC }, []string{"次元 VPC Id が、その service の endpoint を指さない"}},
		"gateway 型の次元":                     {func(a *metricAlarm) { a.Dimensions["Endpoint Type"] = "Gateway" }, []string{"次元 Endpoint Type が、その service の endpoint を指さない"}},
		"次元が3つ":                            {func(a *metricAlarm) { delete(a.Dimensions, "VPC Endpoint Id") }, []string{"次元の名前の集合が違う"}},
		"次元が5つ":                            {func(a *metricAlarm) { a.Dimensions["Subnet Id"] = subnetA }, []string{"次元の名前の集合が違う"}},
		"次元が無い":                            {func(a *metricAlarm) { a.Dimensions = map[string]string{} }, []string{"次元の名前の集合が違う"}},
		"action が無効":                       {func(a *metricAlarm) { a.Enabled = false }, []string{"action が有効（ActionsEnabled）でない"}},
		"ALARM の action が別の Topic":         {func(a *metricAlarm) { a.Actions[0] = []string{topicARN + "-x"} }, []string{"ALARM の action が、通知先の Topic だけでない"}},
		"OK の action が無い":                  {func(a *metricAlarm) { a.Actions[1] = []string{} }, []string{"OK の action が、通知先の Topic だけでない"}},
		"INSUFFICIENT_DATA の action が1つ余る": {func(a *metricAlarm) { a.Actions[2] = []string{topicARN, topicARN + "-x"} }, []string{"INSUFFICIENT_DATA の action が、通知先の Topic だけでない"}},
	} {
		t.Run(name+"は、その点を返す", func(t *testing.T) {
			t.Parallel()

			a := good()
			c.edit(&a)
			assert.Equal(t, c.want, alarmFaults(a, want))
		})
	}
}

func Test_alarm(t *testing.T) {
	t.Parallel()

	with := func(t *testing.T, edit func(m map[string]map[string]any)) map[string]replicatest.Result {
		t.Helper()

		r := responses(t)
		m := alarms()
		edit(m)
		r[kAlarms()] = alarmList(t, m)

		return r
	}

	t.Run("4つの alarm が、endpoint 自身を指し、action が Topic だけなら OK で、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{kCaller, kEndpoints, kAlarms()}, h.aws.Calls)
	})

	swapped := dims("Endpoint Type", "Interface", "Service Name", "com.amazonaws.ap-northeast-1.logs", "VPC Endpoint Id", endpointIDs["ecr.api"], "VPC Id", vpcID)

	for name, c := range map[string]struct {
		edit func(m map[string]map[string]any)
		want []string
	}{
		"VPC Endpoint Id が別の service の endpoint": {func(m map[string]map[string]any) { m["logs"]["Dimensions"] = swapped }, []string{
			"❌ logs の endpoint の alarm が、宣言と違う: 次元 VPC Endpoint Id が、その service の endpoint を指さない\n", "❌ 2つ以上の alarm が、同じ endpoint を指す\n",
		}},
		"VPC Endpoint Id が、この VPC に無い endpoint": {func(m map[string]map[string]any) {
			m["logs"]["Dimensions"] = dims("Endpoint Type", "Interface", "Service Name", "com.amazonaws.ap-northeast-1.logs", "VPC Endpoint Id", "vpce-0a000000000000009", "VPC Id", vpcID)
		}, []string{"❌ logs の endpoint の alarm が、宣言と違う: 次元 VPC Endpoint Id が、その service の endpoint を指さない\n", "✅ 4つの alarm は、互いに違う endpoint を指す\n"}},
		"次元が3つ": {func(m map[string]map[string]any) {
			m["ecr.dkr"]["Dimensions"] = dims("Service Name", "com.amazonaws.ap-northeast-1.ecr.dkr", "VPC Endpoint Id", endpointIDs["ecr.dkr"], "VPC Id", vpcID)
		}, []string{"❌ ecr.dkr の endpoint の alarm が、宣言と違う: 次元の名前の集合が違う\n"}},
		"action の Topic が別": {func(m map[string]map[string]any) {
			m["secretsmanager"]["OKActions"] = []string{"arn:aws:sns:ap-northeast-1:111111111111:other"}
		}, []string{"❌ secretsmanager の endpoint の alarm が、宣言と違う: OK の action が、通知先の Topic だけでない\n"}},
		"action が空": {func(m map[string]map[string]any) { m["ecr.api"]["AlarmActions"] = []string{} }, []string{
			"❌ ecr.api の endpoint の alarm が、宣言と違う: ALARM の action が、通知先の Topic だけでない\n",
		}},
		"別の metric": {func(m map[string]map[string]any) { m["logs"]["MetricName"] = "ActiveConnections" }, []string{
			"❌ logs の endpoint の alarm が、宣言と違う: metric が AWS/PrivateLinkEndpoints の PacketsDropped でない\n",
		}},
		"action が無効（ActionsEnabled が false）": {func(m map[string]map[string]any) { m["ecr.dkr"]["ActionsEnabled"] = false }, []string{
			"❌ ecr.dkr の endpoint の alarm が、宣言と違う: action が有効（ActionsEnabled）でない\n",
		}},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			out, err, res := runStage(t, newHarness(t, with(t, c.edit)).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)

			for _, w := range c.want {
				assert.Contains(t, out, w)
			}

			assert.Equal(t, 5, strings.Count(out, "✅")+strings.Count(out, "❌"))
		})
	}

	okLine := func(service string) string {
		return "✅ " + service + " の endpoint の alarm は、その endpoint 自身を次元に持ち、action は有効で、通知先の Topic だけ\n"
	}

	// reversed は、alarm の要素 m を、確かめの順（service の表の順）と逆に並べた応答。
	reversed := func(t *testing.T, m map[string]map[string]any) replicatest.Result {
		t.Helper()

		list := make([]map[string]any, 0, len(m))
		for _, service := range []string{"secretsmanager", "logs", "ecr.dkr", "ecr.api"} {
			list = append(list, m[service])
		}

		return replicatest.Result{Out: toJSON(t, map[string]any{"MetricAlarms": list, "CompositeAlarms": []map[string]any{}})}
	}

	t.Run("alarm の一覧が確かめの順と逆でも、service ごとの alarm を名前で引いて OK", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kAlarms()] = reversed(t, alarms())

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, okLine("ecr.api")+okLine("ecr.dkr")+okLine("logs")+okLine("secretsmanager")+"✅ 4つの alarm は、互いに違う endpoint を指す\n", out)
	})

	t.Run("逆順の一覧で logs の alarm だけが宣言と違えば、ほかの3つと「互いに違う」は OK のまま", func(t *testing.T) {
		t.Parallel()

		m := alarms()
		m["logs"]["OKActions"] = []string{}

		r := responses(t)
		r[kAlarms()] = reversed(t, m)

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, okLine("ecr.api")+okLine("ecr.dkr")+
			"❌ logs の endpoint の alarm が、宣言と違う: OK の action が、通知先の Topic だけでない\n"+
			okLine("secretsmanager")+"✅ 4つの alarm は、互いに違う endpoint を指す\n", out)
	})

	t.Run("4つの alarm の名前を、それぞれ独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord())

		_, err, _ := runStage(t, h, stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.Len(t, h.aws.CallArgs, 3)
		assert.Equal(t, slices.Concat([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, alarmNames(),
			[]string{"--alarm-types", "MetricAlarm", "--region", region, "--output", "json"}), h.aws.CallArgs[2])
	})

	t.Run("2つの alarm が同じ ID を指せば、どちらの alarm の行と別に NG", func(t *testing.T) {
		t.Parallel()

		r := with(t, func(m map[string]map[string]any) { m["ecr.dkr"]["Dimensions"] = m["ecr.api"]["Dimensions"] })

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 2つ以上の alarm が、同じ endpoint を指す\n")
		assert.Contains(t, out, "❌ ecr.dkr の endpoint の alarm が、宣言と違う: ")
	})

	t.Run("alarm が3つなら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := runStage(t, newHarness(t, with(t, func(m map[string]map[string]any) { delete(m, "logs") })).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ alarm が、interface 型の endpoint ごとの metric の alarm ちょうど4つでない\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("CompositeAlarms が空でなければ NG", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kAlarms()] = alarmList(t, alarms(), map[string]any{"AlarmName": "x"})

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ alarm が、interface 型の endpoint ごとの metric の alarm ちょうど4つでない\n")
	})

	t.Run("endpoint の集合が宣言と違えば NG で、alarm を読まない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, withEndpoints(t, func(m map[string]map[string]any) { delete(m, "logs") })).withRecord(t, testRecord())

		_, err, res := runStage(t, h, stageArgs("alarm"), alarm)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, []string{kCaller, kEndpoints}, h.aws.Calls)
	})

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want error
	}{
		"alarm が 0 件":           {kAlarms(), replicatest.Result{Out: `{"MetricAlarms":[],"CompositeAlarms":[]}`}, replica.ErrResponse},
		"MetricAlarms の欄が無い":    {kAlarms(), replicatest.Result{Out: `{"CompositeAlarms":[]}`}, replica.ErrResponse},
		"MetricAlarms が null":   {kAlarms(), replicatest.Result{Out: `{"MetricAlarms":null}`}, replica.ErrResponse},
		"alarm の一覧に NextToken":  {kAlarms(), replicatest.Result{Out: `{"MetricAlarms":[],"NextToken":"t"}`}, replica.ErrResponse},
		"alarm の一覧を parse できない": {kAlarms(), replicatest.Result{Out: `x`}, replica.ErrResponse},
		"endpoint が 0 件":        {kEndpoints, replicatest.Result{Out: `{"VpcEndpoints":[]}`}, replica.ErrResponse},
		"呼び手を読めない":              {kCaller, replicatest.Result{Out: `x`}, replica.ErrResponse},
		"alarm の読み取りの失敗":        {kAlarms(), replicatest.CLIFailure("\nAn error occurred (AccessDenied) when calling the DescribeAlarms operation: x\n"), replica.ErrAWS},
		"endpoint の読み取りの失敗":     {kEndpoints, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"は、error で返す（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[c.key] = c.r

			out, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
			require.ErrorIs(t, err, c.want)
			assert.NotContains(t, out, "✅")
		})
	}

	for name, edit := range map[string]func(m map[string]map[string]any){
		"Dimensions の欠けた":      func(m map[string]map[string]any) { delete(m["logs"], "Dimensions") },
		"ActionsEnabled の欠けた":  func(m map[string]map[string]any) { delete(m["logs"], "ActionsEnabled") },
		"ActionsEnabled が文字列の": func(m map[string]map[string]any) { m["logs"]["ActionsEnabled"] = "true" },
	} {
		t.Run(name+" alarm は replica.ErrResponse（合格にしない）", func(t *testing.T) {
			t.Parallel()

			out, err, _ := runStage(t, newHarness(t, with(t, edit)).withRecord(t, testRecord()), stageArgs("alarm"), alarm)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("記録の alarm の名前が、service の alarm の名前と違えば、aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		rec.Resources["metric-alarm"] = rec.Resources["metric-alarm"][:3]
		h := newHarness(t, responses(t))
		h.fs.Files[work+"/record.json"] = []byte(toJSON(t, rec))

		s := stageOf(t, h, stageArgs("alarm"), &bytes.Buffer{})
		s.Decl.Kinds["metric-alarm"] = replica.KindDecl{NamesOutput: "alarm_names", Names: s.Decl.Kinds["metric-alarm"].Names[:3], Delete: "none"}

		require.ErrorIs(t, alarm(s), replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("alarm"), alarm)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}
