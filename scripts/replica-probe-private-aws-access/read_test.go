package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func fake(t *testing.T, key string, r replicatest.Result) replica.AWSFunc {
	t.Helper()

	return replicatest.NewFakeAWS(t, map[string]replicatest.Result{key: r}).Run
}

func Test_describe(t *testing.T) {
	t.Parallel()

	type item struct {
		ID string `json:"Id"`
	}

	call := func(t *testing.T, r replicatest.Result) ([]item, error) {
		t.Helper()

		items, _, err := describe[item](fake(t, "ec2 describe-things --output json", r), "Things", "ec2", "describe-things", "--output", "json")

		return items, err
	}

	t.Run("list の欄の要素と、応答の全部の欄を返す", func(t *testing.T) {
		t.Parallel()

		items, body, err := describe[item](fake(t, "ec2 describe-things --output json", replicatest.Result{Out: `{"Things":[{"Id":"a"},{"Id":"b"}],"Other":[]}`}),
			"Things", "ec2", "describe-things", "--output", "json")
		require.NoError(t, err)
		assert.Equal(t, []item{{"a"}, {"b"}}, items)
		assert.Contains(t, body, "Other")
	})

	for name, out := range map[string]string{
		"要素が 0 件":              `{"Things":[]}`,
		"list の欄が無い":           `{"Other":[{"Id":"a"}]}`,
		"list の欄が null":        `{"Things":null}`,
		"list の欄が配列でない":        `{"Things":{"Id":"a"}}`,
		"NextToken が在る":        `{"Things":[{"Id":"a"}],"NextToken":"t"}`,
		"NextToken が null で在る": `{"Things":[{"Id":"a"}],"NextToken":null}`,
		"JSON でない":             `x`,
		"空の応答":                 ``,
		"同じ key が2回在る":         `{"Things":[],"Things":[{"Id":"a"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := call(t, replicatest.Result{Out: out})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す（空と読まない）", func(t *testing.T) {
		t.Parallel()

		_, err := call(t, replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the DescribeThings operation: x\n"))
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NotErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_tagMap(t *testing.T) {
	t.Parallel()

	k, v, other := "tabp:run", thisRun, "x"

	t.Run("key と値の map を返し、tag が無ければ空の map を返す", func(t *testing.T) {
		t.Parallel()

		m, ok := tagMap([]rawTag{{&k, &v}, {&other, &other}})
		require.True(t, ok)
		assert.Equal(t, map[string]string{"tabp:run": thisRun, "x": "x"}, m)

		m, ok = tagMap(nil)
		require.True(t, ok)
		assert.Empty(t, m)
	})

	for name, list := range map[string][]rawTag{
		"key の欠けた tag": {{nil, &v}},
		"値の欠けた tag":    {{&k, nil}},
		"同じ key の重なり":  {{&k, &v}, {&k, &other}},
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			_, ok := tagMap(list)
			assert.False(t, ok)
		})
	}
}

func Test_idPattern(t *testing.T) {
	t.Parallel()

	t.Run("種類ごとの ID の形に当たるものだけを受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, idPattern("vpc-endpoint").MatchString(endpointIDs["logs"]))
		assert.False(t, idPattern("vpc-endpoint").MatchString(vpcID))
		assert.True(t, idPattern("security-group").MatchString(defaultSG))
		assert.True(t, idPattern("route-table").MatchString(mainRoute))
		assert.False(t, idPattern("route-table").MatchString("rtb-"))
	})
}

func Test_readEndpoints(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r replicatest.Result) ([]endpoint, error) {
		t.Helper()

		return readEndpoints(fake(t, kEndpoints, r), region, vpcID)
	}

	t.Run("VPC の filter の値を、1つの独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		_, err := readEndpoints(f.Run, region, vpcID)
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"ec2", "describe-vpc-endpoints", "--filters", "Name=vpc-id,Values=" + vpcID, "--region", region, "--output", "json"}}, f.CallArgs)
	})

	t.Run("5つの endpoint の、型・状態・関連付け・policy・tag を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, endpointList(t, eps(t)))
		require.NoError(t, err)
		require.Len(t, got, 5)
		assert.Equal(t, endpoint{
			ID: endpointIDs["logs"], Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface", State: "available", PrivateDNS: true,
			Subnets: []string{subnetA, subnetC}, Groups: []string{logWriteSG}, Routes: []string{}, Policy: policyDoc(t, "logs"),
			Tags: map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"},
		}, got[2])
		assert.Equal(t, []string{routeTable}, got[4].Routes)
		assert.Empty(t, got[4].Subnets)
		assert.Empty(t, got[4].Groups)
		assert.False(t, got[4].PrivateDNS)
	})

	t.Run("Tags と PolicyDocument の欄が無い要素は、tag も policy も持たない", func(t *testing.T) {
		t.Parallel()

		m := eps(t)
		delete(m["logs"], "Tags")
		delete(m["logs"], "PolicyDocument")

		got, err := read(t, endpointList(t, m))
		require.NoError(t, err)
		assert.Empty(t, got[2].Tags)
		assert.Empty(t, got[2].Policy)
	})

	for name, edit := range map[string]func(m map[string]map[string]any){
		"VpcEndpointId の欠け":            func(m map[string]map[string]any) { delete(m["logs"], "VpcEndpointId") },
		"VpcEndpointId が形の外":           func(m map[string]map[string]any) { m["logs"]["VpcEndpointId"] = "vpce-x" },
		"同じ VpcEndpointId の重なり":        func(m map[string]map[string]any) { m["logs"]["VpcEndpointId"] = endpointIDs["s3"] },
		"別の VPC の要素":                   func(m map[string]map[string]any) { m["logs"]["VpcId"] = otherVPC },
		"VpcId の欠け":                    func(m map[string]map[string]any) { delete(m["s3"], "VpcId") },
		"ServiceName の欠け":              func(m map[string]map[string]any) { delete(m["logs"], "ServiceName") },
		"VpcEndpointType の欠け":          func(m map[string]map[string]any) { delete(m["logs"], "VpcEndpointType") },
		"State の欠け":                    func(m map[string]map[string]any) { delete(m["logs"], "State") },
		"PrivateDnsEnabled の欠け":        func(m map[string]map[string]any) { delete(m["logs"], "PrivateDnsEnabled") },
		"SubnetIds の欠け":                func(m map[string]map[string]any) { delete(m["logs"], "SubnetIds") },
		"SubnetIds が null":             func(m map[string]map[string]any) { m["logs"]["SubnetIds"] = nil },
		"Groups の欠け":                   func(m map[string]map[string]any) { delete(m["logs"], "Groups") },
		"gateway 型の RouteTableIds の欠け": func(m map[string]map[string]any) { delete(m["s3"], "RouteTableIds") },
		"gateway 型の Groups の欠け":        func(m map[string]map[string]any) { delete(m["s3"], "Groups") },
		"Groups の要素の GroupId の欠け":      func(m map[string]map[string]any) { m["logs"]["Groups"] = []map[string]string{{"GroupName": "x"}} },
		"SubnetIds の要素が空":              func(m map[string]map[string]any) { m["logs"]["SubnetIds"] = []string{subnetA, ""} },
		"値の欠けた tag":                    func(m map[string]map[string]any) { m["logs"]["Tags"] = []map[string]string{{"Key": "tabp:run"}} },
		"同じ key の tag": func(m map[string]map[string]any) {
			m["logs"]["Tags"] = append(tags(thisRun, "x"), tags(pastRun, "x")...)
		},
		"endpoint が 0 件": func(m map[string]map[string]any) { clear(m) },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			m := eps(t)
			edit(m)

			_, err := read(t, endpointList(t, m))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for name, out := range map[string]string{
		"VpcEndpoints の欄が無い":  `{}`,
		"VpcEndpoints が null": `{"VpcEndpoints":null}`,
		"要素が null":            `{"VpcEndpoints":[null]}`,
		"NextToken が残る":       `{"VpcEndpoints":[],"NextToken":"t"}`,
		"parse できない":          `{"VpcEndpoints":[`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replicatest.Result{Out: out})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NotErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_readRules(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r replicatest.Result) ([]rule, error) {
		t.Helper()

		return readRules(fake(t, kRules(logWriteSG), r), region, logWriteSG)
	}

	t.Run("Security Group の filter の値を、1つの独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		_, err := readRules(f.Run, region, logWriteSG)
		require.NoError(t, err)
		assert.Equal(t, [][]string{
			{"ec2", "describe-security-group-rules", "--filters", "Name=group-id,Values=" + logWriteSG, "--region", region, "--output", "json"},
		}, f.CallArgs)
	})

	t.Run("向き・protocol・port・参照先と、CIDR か prefix list を持つかを返す", func(t *testing.T) {
		t.Parallel()

		open := ingress("2", logWriteSG, "")
		delete(open, "ReferencedGroupInfo")
		open["CidrIpv4"] = "10.0.0.0/8"

		prefix := ingress("3", logWriteSG, "")
		delete(prefix, "ReferencedGroupInfo")
		prefix["PrefixListId"] = "pl-1"

		all := map[string]any{"SecurityGroupRuleId": "sgr-4", "GroupId": logWriteSG, "IsEgress": true, "IpProtocol": "-1", "CidrIpv6": "::/0"}

		got, err := read(t, ruleList(t, ingress("1", logWriteSG, appSG), open, prefix, all))
		require.NoError(t, err)
		assert.Equal(t, []rule{
			{Protocol: "tcp", From: 443, To: 443, Source: appSG},
			{Protocol: "tcp", From: 443, To: 443, Open: true},
			{Protocol: "tcp", From: 443, To: 443, Open: true},
			{Egress: true, Protocol: "-1", From: -1, To: -1, Open: true},
		}, got)
	})

	for name, edit := range map[string]func(r map[string]any){
		"IsEgress の欠け":            func(r map[string]any) { delete(r, "IsEgress") },
		"IsEgress が null":         func(r map[string]any) { r["IsEgress"] = nil },
		"SecurityGroupRuleId の欠け": func(r map[string]any) { delete(r, "SecurityGroupRuleId") },
		"GroupId の欠け":             func(r map[string]any) { delete(r, "GroupId") },
		"別の Security Group の規則":   func(r map[string]any) { r["GroupId"] = secretReadSG },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			r := ingress("1", logWriteSG, appSG)
			edit(r)

			_, err := read(t, ruleList(t, r))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for name, r := range map[string]replicatest.Result{
		"同じ SecurityGroupRuleId の重なり": ruleList(t, ingress("1", logWriteSG, appSG), ingress("1", logWriteSG, batchSG)),
		"規則が 0 件":                     ruleList(t),
		"SecurityGroupRules の欄が無い":    {Out: `{}`},
		"SecurityGroupRules が null":   {Out: `{"SecurityGroupRules":null}`},
		"NextToken が残る":               {Out: `{"SecurityGroupRules":[{"SecurityGroupRuleId":"sgr-1","GroupId":"` + logWriteSG + `","IsEgress":false}],"NextToken":"t"}`},
		"parse できない":                  {Out: `x`},
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NotErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_readAlarms(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r replicatest.Result) ([]metricAlarm, bool, error) {
		t.Helper()

		return readAlarms(fake(t, kAlarms(), r), region, alarmNames())
	}

	t.Run("名前・metric・次元・3つの状態の action を返す", func(t *testing.T) {
		t.Parallel()

		got, composite, err := read(t, alarmList(t, alarms()))
		require.NoError(t, err)
		require.Len(t, got, 4)
		assert.False(t, composite)
		assert.Equal(t, metricAlarm{
			Name: alarmNames()[2], Namespace: "AWS/PrivateLinkEndpoints", Metric: "PacketsDropped", Enabled: true,
			Dimensions: map[string]string{
				"Endpoint Type": "Interface", "Service Name": "com.amazonaws.ap-northeast-1.logs", "VPC Endpoint Id": endpointIDs["logs"], "VPC Id": vpcID,
			},
			Actions: [3][]string{{topicARN}, {topicARN}, {topicARN}},
		}, got[2])
	})

	t.Run("名指した数より少ない alarm は、error にせずに返す（呼び手が数える）", func(t *testing.T) {
		t.Parallel()

		m := alarms()
		delete(m, "logs")

		got, _, err := read(t, alarmList(t, m))
		require.NoError(t, err)
		assert.Len(t, got, 3)
	})

	t.Run("composite の alarm が応答に在れば true。CompositeAlarms の欄が無いか、空の配列なら false", func(t *testing.T) {
		t.Parallel()

		_, composite, err := read(t, alarmList(t, alarms(), map[string]any{"AlarmName": "x"}))
		require.NoError(t, err)
		assert.True(t, composite)

		_, composite, err = read(t, replicatest.Result{Out: toJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmOf("logs")}})})
		require.NoError(t, err)
		assert.False(t, composite)

		_, composite, err = read(t, replicatest.Result{Out: toJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmOf("logs")}, "CompositeAlarms": []string{}})})
		require.NoError(t, err)
		assert.False(t, composite)
	})

	t.Run("ActionsEnabled が false の alarm を、無効として返す", func(t *testing.T) {
		t.Parallel()

		m := alarms()
		m["logs"]["ActionsEnabled"] = false

		got, _, err := read(t, alarmList(t, m))
		require.NoError(t, err)
		require.Len(t, got, 4)
		assert.False(t, got[2].Enabled)
		assert.True(t, got[0].Enabled)
	})

	t.Run("4つの alarm の名前を、それぞれ独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		_, _, err := readAlarms(f.Run, region, alarmNames())
		require.NoError(t, err)
		require.Len(t, f.CallArgs, 1)
		assert.Equal(t, []string{
			"cloudwatch", "describe-alarms", "--alarm-names",
			thisRun + "-sandbox-vpce-ecr-api-packets-dropped", thisRun + "-sandbox-vpce-ecr-dkr-packets-dropped",
			thisRun + "-sandbox-vpce-logs-packets-dropped", thisRun + "-sandbox-vpce-secretsmanager-packets-dropped",
			"--alarm-types", "MetricAlarm", "--region", region, "--output", "json",
		}, f.CallArgs[0])
	})

	for name, edit := range map[string]func(a map[string]any){
		"AlarmName の欠け":     func(a map[string]any) { delete(a, "AlarmName") },
		"名指していない名前の alarm":  func(a map[string]any) { a["AlarmName"] = pastRun + "-sandbox-vpce-logs-packets-dropped" },
		"同じ AlarmName の重なり": func(a map[string]any) { a["AlarmName"] = alarmNames()[0] },
		"Dimensions の欠け":    func(a map[string]any) { delete(a, "Dimensions") },
		"Dimensions が null": func(a map[string]any) { a["Dimensions"] = nil },
		"値の欠けた次元":           func(a map[string]any) { a["Dimensions"] = []map[string]string{{"Name": "VPC Id"}} },
		"名前の欠けた次元":          func(a map[string]any) { a["Dimensions"] = []map[string]string{{"Value": vpcID}} },
		"同じ名前の次元": func(a map[string]any) {
			a["Dimensions"] = []map[string]string{{"Name": "VPC Id", "Value": vpcID}, {"Name": "VPC Id", "Value": otherVPC}}
		},
		"ActionsEnabled の欄の欠け":          func(a map[string]any) { delete(a, "ActionsEnabled") },
		"ActionsEnabled が null":         func(a map[string]any) { a["ActionsEnabled"] = nil },
		"ActionsEnabled が文字列":           func(a map[string]any) { a["ActionsEnabled"] = "true" },
		"ActionsEnabled が数":             func(a map[string]any) { a["ActionsEnabled"] = 1 },
		"AlarmActions の欄の欠け":            func(a map[string]any) { delete(a, "AlarmActions") },
		"OKActions の欄の欠け":               func(a map[string]any) { delete(a, "OKActions") },
		"InsufficientDataActions の欄の欠け": func(a map[string]any) { delete(a, "InsufficientDataActions") },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			m := alarms()
			edit(m["logs"])

			_, _, err := read(t, alarmList(t, m))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for name, out := range map[string]string{
		"alarm が 0 件":              `{"MetricAlarms":[],"CompositeAlarms":[]}`,
		"MetricAlarms の欄が無い":       `{"CompositeAlarms":[]}`,
		"MetricAlarms が null":      `{"MetricAlarms":null}`,
		"NextToken が残る":            toJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmOf("logs")}, "NextToken": "t"}),
		"CompositeAlarms が配列でない":   toJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmOf("logs")}, "CompositeAlarms": "x"}),
		"CompositeAlarms が object": toJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmOf("logs")}, "CompositeAlarms": map[string]any{}}),
		"metric の alarm が4つでも CompositeAlarms が null": toJSON(t, map[string]any{
			"MetricAlarms": []map[string]any{alarmOf("ecr.api"), alarmOf("ecr.dkr"), alarmOf("logs"), alarmOf("secretsmanager")}, "CompositeAlarms": nil,
		}),
		"parse できない": `{`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := read(t, replicatest.Result{Out: out})
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, _, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
		require.NotErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_readCaller(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r replicatest.Result) (caller, error) {
		t.Helper()

		return readCaller(fake(t, kCaller, r), region)
	}
	identity := func(t *testing.T, acct, arn string) replicatest.Result {
		t.Helper()

		return replicatest.Result{Out: toJSON(t, map[string]string{"Account": acct, "Arn": arn})}
	}

	t.Run("partition とアカウントを返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, identity(t, account, "arn:aws:sts::"+account+":assumed-role/r/s"))
		require.NoError(t, err)
		assert.Equal(t, caller{Partition: "aws", Account: account}, got)

		got, err = read(t, identity(t, account, "arn:aws-us-gov:sts::"+account+":assumed-role/r/s"))
		require.NoError(t, err)
		assert.Equal(t, "aws-us-gov", got.Partition)
	})

	for name, r := range map[string]replicatest.Result{
		"Arn が無い":                    identity(t, account, ""),
		"Arn が ARN の形でない":            identity(t, account, "x:aws:sts::"+account+":assumed-role/r/s"),
		"partition が形の外":             identity(t, account, "arn:AWS:sts::"+account+":assumed-role/r/s"),
		"Account が無い":                identity(t, "", "arn:aws:sts:::assumed-role/r/s"),
		"Account が12桁でない":            identity(t, "1", "arn:aws:sts::1:assumed-role/r/s"),
		"Arn のアカウントが違う":              identity(t, account, "arn:aws:sts::222222222222:assumed-role/r/s"),
		"JSON でない":                   {Out: `x`},
		"空の object":                  {Out: `{}`},
		"Account が二重（最後の値は Arn と合う）": {Out: `{"Account":"222222222222","Account":"` + account + `","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s"}`},
		"Arn が二重（最後の値は Account と合う）": {Out: `{"Account":"` + account + `","Arn":"arn:aws:sts::222222222222:assumed-role/r/s","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s"}`},
		"同じ正しい Account が二重":          {Out: `{"Account":"` + account + `","Account":"` + account + `","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s"}`},
		"同じ正しい Arn が二重":              {Out: `{"Account":"` + account + `","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s"}`},
		"大文字小文字だけが違う key の重なり":       {Out: `{"account":"222222222222","Account":"` + account + `","Arn":"arn:aws:sts::` + account + `:assumed-role/r/s"}`},
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_readImplicit(t *testing.T) {
	t.Parallel()

	group := func(t *testing.T, items ...map[string]any) replicatest.Result {
		t.Helper()

		return replicatest.Result{Out: toJSON(t, map[string]any{"SecurityGroups": items})}
	}
	read := func(t *testing.T, r replicatest.Result) (string, map[string]string, error) {
		t.Helper()

		return readImplicit(fake(t, kDefaultSG, r), region, vpcID, defaultGroup)
	}

	t.Run("既定の Security Group の ID と tag を返す。Tags の欄が無ければ tag を持たない", func(t *testing.T) {
		t.Parallel()

		id, got, err := read(t, group(t, map[string]any{"GroupId": defaultSG, "VpcId": vpcID, "Tags": tags(thisRun, "private-aws-access")}))
		require.NoError(t, err)
		assert.Equal(t, defaultSG, id)
		assert.Equal(t, map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"}, got)

		_, got, err = read(t, group(t, map[string]any{"GroupId": defaultSG, "VpcId": vpcID}))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("VPC の filter と、資源を選ぶ filter を、それぞれ独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		_, _, err := readImplicit(f.Run, region, vpcID, defaultGroup)
		require.NoError(t, err)

		_, _, err = readImplicit(f.Run, region, vpcID, mainRouteTable)
		require.NoError(t, err)

		assert.Equal(t, [][]string{
			{"ec2", "describe-security-groups", "--filters", "Name=vpc-id,Values=" + vpcID, "Name=group-name,Values=default", "--region", region, "--output", "json"},
			{"ec2", "describe-route-tables", "--filters", "Name=vpc-id,Values=" + vpcID, "Name=association.main,Values=true", "--region", region, "--output", "json"},
		}, f.CallArgs)
	})

	t.Run("main の Route Table は、main の関連付けの filter で読む", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		id, got, err := readImplicit(f.Run, region, vpcID, mainRouteTable)
		require.NoError(t, err)
		assert.Equal(t, mainRoute, id)
		assert.Contains(t, got, "tabp:run")
		assert.Equal(t, []string{kMainRoute}, f.Calls)
	})

	for name, r := range map[string]replicatest.Result{
		"要素が 0 件":              group(t),
		"要素が2つ":                group(t, map[string]any{"GroupId": defaultSG, "VpcId": vpcID}, map[string]any{"GroupId": appSG, "VpcId": vpcID}),
		"ID の欠け":               group(t, map[string]any{"VpcId": vpcID}),
		"ID が形の外":              group(t, map[string]any{"GroupId": mainRoute, "VpcId": vpcID}),
		"VpcId の欠け":            group(t, map[string]any{"GroupId": defaultSG}),
		"別の VPC の要素":           group(t, map[string]any{"GroupId": defaultSG, "VpcId": otherVPC}),
		"値の欠けた tag":            group(t, map[string]any{"GroupId": defaultSG, "VpcId": vpcID, "Tags": []map[string]string{{"Key": "k"}}}),
		"Tags が配列でない":          group(t, map[string]any{"GroupId": defaultSG, "VpcId": vpcID, "Tags": "x"}),
		"SecurityGroups の欄が無い": {Out: `{}`},
		"NextToken が残る":        {Out: `{"SecurityGroups":[{"GroupId":"` + defaultSG + `","VpcId":"` + vpcID + `"}],"NextToken":"t"}`},
		"parse できない":           {Out: `[`},
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := read(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, _, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_readOne(t *testing.T) {
	t.Parallel()

	sel := selector{"subnet", "describe-subnets", "Subnets", "SubnetId", "Name=subnet-id,Values=" + subnetSpare}
	read := func(t *testing.T, items ...map[string]any) (single, error) {
		t.Helper()

		return readOne(fake(t, kSpareSubnet, subnetList(t, items...)), region, vpcID, sel)
	}

	t.Run("選んだ1つの資源の ID と tag と AZ を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, spareSubnetItem())
		require.NoError(t, err)
		assert.Equal(t, single{ID: subnetSpare, Tags: map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"}, Zone: spareZone}, got)
	})

	t.Run("AvailabilityZone と Tags の欄が無ければ、AZ は空で、tag を持たない", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, map[string]any{"SubnetId": subnetSpare, "VpcId": vpcID})
		require.NoError(t, err)
		assert.Equal(t, single{ID: subnetSpare, Tags: map[string]string{}}, got)
	})

	for name, edit := range map[string]func(m map[string]any){
		"AvailabilityZone が数":  func(m map[string]any) { m["AvailabilityZone"] = 1 },
		"AvailabilityZone が配列": func(m map[string]any) { m["AvailabilityZone"] = []string{spareZone} },
		"別の VPC の要素":           func(m map[string]any) { m["VpcId"] = otherVPC },
		"ID が別の種類の形":           func(m map[string]any) { m["SubnetId"] = routeSpare },
		"Tags が配列でない":          func(m map[string]any) { m["Tags"] = "x" },
		"同じ key の tag が2つ":     func(m map[string]any) { m["Tags"] = append(tags(thisRun, "private-aws-access"), tags(pastRun, "x")...) },
		"ID の欠け":               func(m map[string]any) { delete(m, "SubnetId") },
		"VpcId の欠け":            func(m map[string]any) { delete(m, "VpcId") },
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			m := spareSubnetItem()
			edit(m)

			_, err := read(t, m)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("subnet でない種類は、AvailabilityZone を読まない（文字列でなくても、ID と tag を返す）", func(t *testing.T) {
		t.Parallel()

		m := spareRouteItem()
		m["RouteTableId"], m["AvailabilityZone"] = mainRoute, 1

		got, err := readOne(fake(t, kMainRoute, routeTableList(t, m)), region, vpcID, mainRouteTable)
		require.NoError(t, err)
		assert.Equal(t, single{ID: mainRoute, Tags: map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"}}, got)
	})

	t.Run("要素が 0 件か2つなら replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		_, err := read(t)
		require.ErrorIs(t, err, replica.ErrResponse)

		_, err = read(t, spareSubnetItem(), spareSubnetItem())
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := readOne(fake(t, kSpareSubnet, replicatest.Result{Err: replica.ErrAWS}), region, vpcID, sel)
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_readSpare(t *testing.T) {
	t.Parallel()

	subnet := func(t *testing.T, r replicatest.Result) (single, error) {
		t.Helper()

		return readSpare(fake(t, kSpareSubnet, r), region, vpcID, "subnet", subnetSpare)
	}
	table := func(t *testing.T, r replicatest.Result) (single, error) {
		t.Helper()

		return readSpare(fake(t, kSpareRoute, r), region, vpcID, "route-table", routeSpare)
	}

	t.Run("予備の subnet の tag と AZ を返す", func(t *testing.T) {
		t.Parallel()

		got, err := subnet(t, subnetList(t, spareSubnetItem()))
		require.NoError(t, err)
		assert.Equal(t, single{ID: subnetSpare, Tags: map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"}, Zone: spareZone}, got)
	})

	t.Run("予備の Route Table の tag を返す（AZ を求めない）", func(t *testing.T) {
		t.Parallel()

		got, err := table(t, routeTableList(t, spareRouteItem()))
		require.NoError(t, err)
		assert.Equal(t, single{ID: routeSpare, Tags: map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access"}}, got)
	})

	t.Run("VPC の filter と、ID の filter を、それぞれ独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, responses(t))

		_, err := readSpare(f.Run, region, vpcID, "subnet", subnetSpare)
		require.NoError(t, err)

		_, err = readSpare(f.Run, region, vpcID, "route-table", routeSpare)
		require.NoError(t, err)

		assert.Equal(t, [][]string{
			{"ec2", "describe-subnets", "--filters", "Name=vpc-id,Values=" + vpcID, "Name=subnet-id,Values=" + subnetSpare, "--region", region, "--output", "json"},
			{"ec2", "describe-route-tables", "--filters", "Name=vpc-id,Values=" + vpcID, "Name=route-table-id,Values=" + routeSpare, "--region", region, "--output", "json"},
		}, f.CallArgs)
	})

	with := func(item map[string]any, edit func(m map[string]any)) map[string]any {
		edit(item)

		return item
	}

	for name, r := range map[string]replicatest.Result{
		"要素が 0 件":        subnetList(t),
		"要素が2つ":          subnetList(t, spareSubnetItem(), with(spareSubnetItem(), func(m map[string]any) { m["SubnetId"] = subnetA })),
		"名指した ID と違う要素":  subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["SubnetId"] = subnetA })),
		"ID の欠け":         subnetList(t, with(spareSubnetItem(), func(m map[string]any) { delete(m, "SubnetId") })),
		"別の VPC の要素":     subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["VpcId"] = otherVPC })),
		"VpcId の欠け":      subnetList(t, with(spareSubnetItem(), func(m map[string]any) { delete(m, "VpcId") })),
		"AZ の欠け":         subnetList(t, with(spareSubnetItem(), func(m map[string]any) { delete(m, "AvailabilityZone") })),
		"AZ が null":      subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = nil })),
		"AZ が空文字":        subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = "" })),
		"AZ が数":          subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["AvailabilityZone"] = 1 })),
		"値の欠けた tag":      subnetList(t, with(spareSubnetItem(), func(m map[string]any) { m["Tags"] = []map[string]string{{"Key": "k"}} })),
		"Subnets の欄が無い":  {Out: `{}`},
		"Subnets が null": {Out: `{"Subnets":null}`},
		"NextToken が残る":  {Out: `{"Subnets":[{"SubnetId":"` + subnetSpare + `","VpcId":"` + vpcID + `","AvailabilityZone":"` + spareZone + `"}],"NextToken":"t"}`},
		"parse できない":     {Out: `[`},
	} {
		t.Run("予備の subnet の、"+name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := subnet(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	for name, r := range map[string]replicatest.Result{
		"要素が 0 件":            routeTableList(t),
		"名指した ID と違う要素":      routeTableList(t, with(spareRouteItem(), func(m map[string]any) { m["RouteTableId"] = routeTable })),
		"別の VPC の要素":         routeTableList(t, with(spareRouteItem(), func(m map[string]any) { m["VpcId"] = otherVPC })),
		"RouteTables が null": {Out: `{"RouteTables":null}`},
		"NextToken が残る":      {Out: `{"RouteTables":[{"RouteTableId":"` + routeSpare + `","VpcId":"` + vpcID + `"}],"NextToken":"t"}`},
	} {
		t.Run("予備の Route Table の、"+name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := table(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := subnet(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_readServiceZones(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r replicatest.Result) ([]string, error) {
		t.Helper()

		return readServiceZones(fake(t, kLogsService, r), region, "logs")
	}
	with := func(edit func(m map[string]any)) map[string]any {
		m := serviceDetail("Interface", "ap-northeast-1a", spareZone)
		edit(m)

		return m
	}

	t.Run("interface 型の endpoint service が在る AZ を返し、service の名前を独立した引数で渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{kLogsService: serviceList(t, serviceDetail("Interface", "ap-northeast-1a", spareZone))})

		got, err := readServiceZones(f.Run, region, "logs")
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1a", spareZone}, got)
		assert.Equal(t, [][]string{{"ec2", "describe-vpc-endpoint-services", "--service-names", logsService, "--region", region, "--output", "json"}}, f.CallArgs)
	})

	t.Run("同じ名前の gateway 型の要素が並んでいても、interface 型の要素の AZ だけを返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, serviceList(t, serviceDetail("Gateway", "ap-northeast-1c"), serviceDetail("Interface", spareZone)))
		require.NoError(t, err)
		assert.Equal(t, []string{spareZone}, got)
	})

	t.Run("AZ が空の配列なら、空を返す（読めない応答にしない）", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, serviceList(t, serviceDetail("Interface")))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, r := range map[string]replicatest.Result{
		"要素が 0 件":               serviceList(t),
		"ServiceDetails の欄が無い":  {Out: `{"ServiceNames":["` + logsService + `"]}`},
		"ServiceDetails が null": {Out: `{"ServiceDetails":null}`},
		"NextToken が残る":         {Out: toJSON(t, map[string]any{"ServiceDetails": []map[string]any{serviceDetail("Interface", spareZone)}, "NextToken": "t"})},
		"parse できない":            {Out: `[`},
		"名指していない service の要素":   serviceList(t, with(func(m map[string]any) { m["ServiceName"] = "com.amazonaws.ap-northeast-1.s3" })),
		"名指した service と、別の service": serviceList(t, serviceDetail("Interface", spareZone), with(func(m map[string]any) {
			m["ServiceName"] = "com.amazonaws.ap-northeast-1.s3"
			m["ServiceType"] = []map[string]string{{"ServiceType": "Gateway"}}
		})),
		"ServiceName の欠け":                        serviceList(t, with(func(m map[string]any) { delete(m, "ServiceName") })),
		"interface 型の要素が無い":                      serviceList(t, serviceDetail("Gateway", spareZone)),
		"interface 型の要素が2つ":                      serviceList(t, serviceDetail("Interface", spareZone), serviceDetail("Interface", "ap-northeast-1a")),
		"ServiceType の欠け":                        serviceList(t, with(func(m map[string]any) { delete(m, "ServiceType") })),
		"interface 型の要素と、ServiceType の欠けた要素":     serviceList(t, serviceDetail("Interface", spareZone), with(func(m map[string]any) { delete(m, "ServiceType") })),
		"interface 型の要素と、ServiceType が null の要素": serviceList(t, serviceDetail("Interface", spareZone), with(func(m map[string]any) { m["ServiceType"] = nil })),
		"interface 型の要素と、ServiceType が空の配列の要素":   serviceList(t, serviceDetail("Interface", spareZone), with(func(m map[string]any) { m["ServiceType"] = []map[string]string{} })),
		"interface 型の要素と、型の名前が空文字の要素":            serviceList(t, serviceDetail("Interface", spareZone), serviceDetail("", "ap-northeast-1a")),
		"interface 型の要素と、gateway 型を2回持つ要素": serviceList(t, serviceDetail("Interface", spareZone), with(func(m map[string]any) {
			m["ServiceType"] = []map[string]string{{"ServiceType": "Gateway"}, {"ServiceType": "Gateway"}}
		})),
		"1つの要素が interface 型を2回持つ": serviceList(t, with(func(m map[string]any) {
			m["ServiceType"] = []map[string]string{{"ServiceType": "Interface"}, {"ServiceType": "Interface"}}
		})),
		"ServiceType が文字列":         serviceList(t, with(func(m map[string]any) { m["ServiceType"] = "Interface" })),
		"AvailabilityZones の欠け":    serviceList(t, with(func(m map[string]any) { delete(m, "AvailabilityZones") })),
		"AvailabilityZones が null": serviceList(t, with(func(m map[string]any) { m["AvailabilityZones"] = nil })),
		"AvailabilityZones が文字列":   serviceList(t, with(func(m map[string]any) { m["AvailabilityZones"] = spareZone })),
		"AZ の要素が空文字":               serviceList(t, with(func(m map[string]any) { m["AvailabilityZones"] = []string{spareZone, ""} })),
		"AZ の要素が null":             serviceList(t, with(func(m map[string]any) { m["AvailabilityZones"] = []any{spareZone, nil} })),
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, replicatest.Result{Err: replica.ErrAWS})
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}
