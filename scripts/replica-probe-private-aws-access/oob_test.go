package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	kModifyLogs = "ec2 modify-vpc-endpoint --vpc-endpoint-id vpce-0a000000000000003 --add-security-group-ids " + appSG + " --remove-subnet-ids " + subnetC + tail
	kModifyS3   = "ec2 modify-vpc-endpoint --vpc-endpoint-id vpce-0a000000000000005 --remove-route-table-ids " + routeTable + tail

	planPath    = work + "/oob.tfplan"
	restorePath = work + "/oob-restore.tfplan"
	logsAddr    = `module.private_aws_access.module.interface_endpoints.aws_vpc_endpoint.this["logs"]`
	s3Addr      = "module.private_aws_access.module.gateway_endpoint[0].aws_vpc_endpoint.s3"
)

// injectedEps は、oob-inject が変えた後の endpoint の要素。
func injectedEps(t *testing.T) map[string]map[string]any {
	t.Helper()

	m := eps(t)
	m["logs"]["Groups"] = []map[string]string{{"GroupId": logWriteSG}, {"GroupId": appSG}}
	m["logs"]["SubnetIds"] = []string{subnetA}
	m["s3"]["RouteTableIds"] = []string{}

	return m
}

// injectResponses は、書き込みが通り、読み直すと変えたとおりになっている応答。最初の読み取りは宣言どおり。
func injectResponses(t *testing.T) (map[string]replicatest.Result, replicatest.Result) {
	t.Helper()

	r := responses(t)
	before := r[kEndpoints]
	r[kEndpoints] = endpointList(t, injectedEps(t))
	r[kModifyLogs] = replicatest.Result{Out: `{"Return":true}`}
	r[kModifyS3] = replicatest.Result{Out: `{"Return":true}`}

	return r, before
}

// sleeper は、呼ばれた待ちを控える。
type sleeper struct{ slept []time.Duration }

func (s *sleeper) sleep(d time.Duration) { s.slept = append(s.slept, d) }

func planArgs(out string) []string {
	args := []string{"plan", "-state=" + statePath, "-var=project=" + thisRun, "-detailed-exitcode", "-input=false", "-json"}
	if out != "" {
		args = append(args, "-out="+out)
	}

	return args
}

func tfPlan(out string, code int) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: planArgs(out), Code: code}
}

func tfShow(path, out string) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: []string{"show", "-json", path}, Out: out}
}

func tfApply(path string, code int) replicatest.TFStep {
	return replicatest.TFStep{Dir: fixtureDir, DataDir: dataDir, Args: []string{"apply", "-state=" + statePath, "-input=false", "-json", path}, Code: code}
}

// logsChange と s3Change は、帯域外の関連付けを宣言へ戻す update の、resource_changes の要素。logs は、apply の後に決まる
// 属性（network_interface_ids）を持つ。
func logsChange() map[string]any {
	return map[string]any{"address": logsAddr, "type": "aws_vpc_endpoint", "change": map[string]any{
		"actions": []string{"update"},
		"before": map[string]any{
			"id": "vpce-0a000000000000003", "policy": "p", "security_group_ids": []string{appSG, logWriteSG}, "subnet_ids": []string{subnetA},
			"route_table_ids": []string{}, "network_interface_ids": []string{"eni-1"}, "tags_all": map[string]string{"tabp:run": thisRun},
		},
		"after": map[string]any{
			"id": "vpce-0a000000000000003", "policy": "p", "security_group_ids": []string{logWriteSG}, "subnet_ids": []string{subnetA, subnetC},
			"route_table_ids": []string{}, "tags_all": map[string]string{"tabp:run": thisRun},
		},
		"after_unknown": map[string]any{"network_interface_ids": true, "security_group_ids": []bool{false}, "subnet_ids": []bool{false, false}, "tags_all": map[string]any{}},
	}}
}

func s3Change() map[string]any {
	return map[string]any{"address": s3Addr, "type": "aws_vpc_endpoint", "change": map[string]any{
		"actions":       []string{"update"},
		"before":        map[string]any{"id": "vpce-0a000000000000005", "policy": "p", "route_table_ids": []string{}},
		"after":         map[string]any{"id": "vpce-0a000000000000005", "policy": "p", "route_table_ids": []string{routeTable}},
		"after_unknown": map[string]any{"route_table_ids": []bool{false}},
	}}
}

func noop(address string) map[string]any {
	return map[string]any{"address": address, "change": map[string]any{"actions": []string{"no-op"}, "before": map[string]any{"id": "x"}, "after": map[string]any{"id": "x"}}}
}

func inner(c map[string]any) map[string]any { return c["change"].(map[string]any) }

func planJSON(t *testing.T, changes ...map[string]any) string {
	t.Helper()

	return toJSON(t, map[string]any{"format_version": "1.2", "resource_changes": changes})
}

// restorePlan は、2つの update と、変わらない資源を持つ、宣言へ戻す plan。
func restorePlan(t *testing.T) string {
	t.Helper()

	return planJSON(t, noop("aws_vpc.this"), logsChange(), s3Change(), noop("aws_subnet.a"))
}

func parsed(t *testing.T, changes ...map[string]any) []change {
	t.Helper()

	got, err := parsePlan([]byte(planJSON(t, changes...)))
	require.NoError(t, err)

	return got
}

func Test_pickTarget(t *testing.T) {
	t.Parallel()

	list := []endpoint{
		{ID: "1", Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface"}, {ID: "2", Service: "com.amazonaws.ap-northeast-1.s3", Type: "Gateway"},
		{ID: "3", Service: "com.amazonaws.ap-northeast-1.ecr.api", Type: "Interface"},
	}

	t.Run("service と型で、ただ1つに決める", func(t *testing.T) {
		t.Parallel()

		got, ok := pickTarget(list, region, "logs", "Interface")
		require.True(t, ok)
		assert.Equal(t, "1", got.ID)

		got, ok = pickTarget(list, region, "s3", "Gateway")
		require.True(t, ok)
		assert.Equal(t, "2", got.ID)
	})

	for name, c := range map[string]struct {
		list         []endpoint
		service, typ string
	}{
		"候補が 0":         {list, "secretsmanager", "Interface"},
		"候補が2つ":         {append([]endpoint{{ID: "9", Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface"}}, list...), "logs", "Interface"},
		"型が違う":          {list, "s3", "Interface"},
		"別の region の名前": {[]endpoint{{ID: "1", Service: "com.amazonaws.us-east-1.logs", Type: "Interface"}}, "logs", "Interface"},
		"名前の末尾だけが同じ":    {[]endpoint{{ID: "1", Service: "com.amazonaws.ap-northeast-1.x.logs", Type: "Interface"}}, "logs", "Interface"},
		"endpoint が無い":  {nil, "logs", "Interface"},
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			_, ok := pickTarget(c.list, region, c.service, c.typ)
			assert.False(t, ok)
		})
	}
}

func Test_owned(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		tags map[string]string
		want bool
	}{
		"この run の tag の対":   {map[string]string{"tabp:run": thisRun, "tabp:usecase": "private-aws-access", "Name": "x"}, true},
		"別の run の tag":      {map[string]string{"tabp:run": pastRun, "tabp:usecase": "private-aws-access"}, false},
		"別の usecase の tag":  {map[string]string{"tabp:run": thisRun, "tabp:usecase": "state-backend"}, false},
		"run の tag の欠け":     {map[string]string{"tabp:usecase": "private-aws-access"}, false},
		"usecase の tag の欠け": {map[string]string{"tabp:run": thisRun}, false},
		"tag が無い":           {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, owned(endpoint{Tags: c.tags}, thisRun))
		})
	}
}

func Test_injectedForm(t *testing.T) {
	t.Parallel()

	t.Run("interface 型は Security Group を1つ足して subnet を1つ外し、gateway 型は Route Table を外す", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		iface, gw := injectedForm(rec)
		assert.Equal(t, association{Subnets: []string{subnetA}, Groups: []string{logWriteSG, appSG}, Routes: []string{}}, iface)
		assert.Equal(t, association{Subnets: []string{}, Groups: []string{}, Routes: []string{}}, gw)
		assert.Equal(t, []string{logWriteSG}, declared(rec, "logs").Groups, "宣言の形を書き換えない")
	})
}

func Test_oobInject(t *testing.T) {
	t.Parallel()

	t.Run("書き込みが通り、読み直しがすぐ変えたとおりなら、待たずに OK", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, err, res := runStage(t, h, stageArgs("oob-inject"), oobInject)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})
}

func Test_inject(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, h *harness) (string, *sleeper, error, error) {
		t.Helper()

		sl := &sleeper{}
		out, err, res := runStage(t, h, stageArgs("oob-inject"), func(s *replica.Stage) error { return inject(s, sl.sleep) })

		return out, sl, err, res
	}
	writes := func(h *harness) []string {
		var w []string

		for _, c := range h.aws.Calls {
			if strings.Contains(c, "modify-vpc-endpoint") {
				w = append(w, c)
			}
		}

		return w
	}

	t.Run("対象を確かめてから2つの書き込みを打ち、読み直して確かめ、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ logs の endpoint は、帯域外に変えたとおりの関連付けで available\n✅ s3 の endpoint は、帯域外に変えたとおりの関連付けで available\n", out)
		assert.Equal(t, []string{kEndpoints, kModifyLogs, kModifyS3, kEndpoints}, h.aws.Calls)
		assert.Empty(t, sl.slept)
	})

	t.Run("available へ戻るまで、間隔を置いて読み直す", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		pending := injectedEps(t)
		pending["logs"]["State"] = "pending"
		stale := eps(t)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before, endpointList(t, stale), endpointList(t, pending)}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
		assert.Equal(t, []time.Duration{pollInterval, pollInterval}, sl.slept)
		assert.Len(t, h.aws.Calls, 6)
	})

	t.Run("限った回数だけ読み直しても変えたとおりにならなければ NG", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		pending := injectedEps(t)
		pending["logs"]["State"] = "pending"
		r[kEndpoints] = endpointList(t, pending)

		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, sl, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、帯域外に変えたとおりにならない: State が available でない\n")
		assert.Contains(t, out, "✅ s3 の endpoint は、帯域外に変えたとおりの関連付けで available\n")
		assert.Len(t, sl.slept, pollAttempts-1)
		assert.Len(t, h.aws.Calls, 3+pollAttempts)
	})

	second := func(t *testing.T) map[string]any {
		t.Helper()

		e := ep(t, "logs")
		e["VpcEndpointId"] = "vpce-0a000000000000009"

		return e
	}

	for name, c := range map[string]struct {
		edit func(t *testing.T, m map[string]map[string]any)
		want error
	}{
		"logs の endpoint が別の run の tag": {func(_ *testing.T, m map[string]map[string]any) {
			m["logs"]["Tags"] = tags(pastRun, "private-aws-access")
		}, replica.ErrPrecondition},
		"S3 の endpoint が別の usecase の tag": {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["Tags"] = tags(thisRun, "state-backend") }, replica.ErrPrecondition},
		"logs の endpoint の tag の欠け":       {func(_ *testing.T, m map[string]map[string]any) { delete(m["logs"], "Tags") }, replica.ErrPrecondition},
		"S3 の endpoint の usecase の tag の欠け": {func(_ *testing.T, m map[string]map[string]any) {
			m["s3"]["Tags"] = []map[string]string{{"Key": "tabp:run", "Value": thisRun}}
		}, replica.ErrPrecondition},
		"logs の endpoint が別の VPC":         {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["VpcId"] = otherVPC }, replica.ErrResponse},
		"logs の endpoint の候補が2つ":          {func(t *testing.T, m map[string]map[string]any) { m["extra"] = second(t) }, replica.ErrPrecondition},
		"logs の endpoint が無い":             {func(_ *testing.T, m map[string]map[string]any) { delete(m, "logs") }, replica.ErrPrecondition},
		"S3 の endpoint が無い":               {func(_ *testing.T, m map[string]map[string]any) { delete(m, "s3") }, replica.ErrPrecondition},
		"S3 の endpoint が interface 型":     {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["VpcEndpointType"] = "Interface" }, replica.ErrPrecondition},
		"logs の endpoint の関連付けが、既に宣言と違う":  {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["SubnetIds"] = []string{subnetA} }, replica.ErrPrecondition},
		"S3 の endpoint の関連付けが、既に宣言と違う":    {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["RouteTableIds"] = []string{} }, replica.ErrPrecondition},
		"logs の endpoint が available でない": {func(_ *testing.T, m map[string]map[string]any) { m["logs"]["State"] = "pending" }, replica.ErrPrecondition},
		"endpoint が 0 件":                  {func(_ *testing.T, m map[string]map[string]any) { clear(m) }, replica.ErrResponse},
	} {
		t.Run(name+"なら、書き込まない", func(t *testing.T) {
			t.Parallel()

			r, _ := injectResponses(t)
			h := newHarness(t, r).withRecord(t, testRecord())
			m := eps(t)
			c.edit(t, m)
			h.aws.Queue[kEndpoints] = []replicatest.Result{endpointList(t, m)}

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
			assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
		})
	}

	t.Run("1つ目の書き込みが通らなければ NG で、2つ目を打たない", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		r[kModifyLogs] = unauthorized("ModifyVpcEndpoint")
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint の関連付けの書き換えの要求が、通らなかった\n診断: kind=cli; operation=ModifyVpcEndpoint; code=UnauthorizedOperation")
		assert.Equal(t, []string{kModifyLogs}, writes(h))
		assert.Len(t, h.aws.Calls, 2)
	})

	t.Run("2つ目の書き込みが通らなければ NG で、読み直さない", func(t *testing.T) {
		t.Parallel()

		r, before := injectResponses(t)
		r[kModifyS3] = unauthorized("ModifyVpcEndpoint")
		h := newHarness(t, r).withRecord(t, testRecord())
		h.aws.Queue[kEndpoints] = []replicatest.Result{before}

		out, _, err, res := run(t, h)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ s3 の endpoint の Route Table の取り外しの要求が、通らなかった\n")
		assert.Equal(t, []string{kEndpoints, kModifyLogs, kModifyS3}, h.aws.Calls)
	})

	for name, edit := range map[string]func(m map[string]map[string]any){
		"書き込んだ endpoint が、読み直した応答に無い": func(m map[string]map[string]any) { delete(m, "s3") },
		"読み直した endpoint の ID が違う":     func(m map[string]map[string]any) { m["logs"]["VpcEndpointId"] = "vpce-0a000000000000009" },
		"読み直した応答の SubnetIds の欠け":      func(m map[string]map[string]any) { delete(m["logs"], "SubnetIds") },
	} {
		t.Run(name+"なら replica.ErrResponse（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			m := injectedEps(t)
			edit(m)
			r[kEndpoints] = endpointList(t, m)
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}

			out, _, err, _ := run(t, h)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, out, "✅")
		})
	}

	for _, key := range []string{kModifyLogs, kModifyS3} {
		t.Run("aws を起動できなければ replica.ErrAWS で、後の要求を打たない: "+strings.Fields(key)[3], func(t *testing.T) {
			t.Parallel()

			r, before := injectResponses(t)
			r[key] = replicatest.Result{Err: replica.ErrAWS}
			h := newHarness(t, r).withRecord(t, testRecord())
			h.aws.Queue[kEndpoints] = []replicatest.Result{before}

			_, _, err, _ := run(t, h)
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Equal(t, key, h.aws.Calls[len(h.aws.Calls)-1])
		})
	}

	t.Run("最初の読み取りが aws の失敗なら replica.ErrAWS で、書き込まない", func(t *testing.T) {
		t.Parallel()

		r, _ := injectResponses(t)
		r[kEndpoints] = replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the DescribeVpcEndpoints operation: x\n")
		h := newHarness(t, r).withRecord(t, testRecord())

		_, _, err, _ := run(t, h)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Empty(t, writes(h))
	})

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, _, err, _ := run(t, h)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_injected(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, h *harness) error {
		t.Helper()

		return injected(stageOf(t, h, fixtureArgs("oob-plan"), &bytes.Buffer{}))
	}

	t.Run("oob-inject の結果が 0 なら nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, check(t, newHarness(t, nil).withResult("oob-inject", "0\n")))
	})

	for name, code := range map[string]string{"1（合わない）": "1\n", "2（判定できない）": "2\n", "空": "", "改行が無い": "0", "0 で始まる別の値": "01\n"} {
		t.Run("結果が "+name+" なら replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-inject", code)), replica.ErrPrecondition)
		})
	}

	t.Run("結果の file が無ければ replica.ErrPrecondition（ほかの段の 0 を読まない）", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, check(t, newHarness(t, nil).withResult("oob-plan", "0\n")), replica.ErrPrecondition)
	})

	t.Run("結果を読めなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withResult("oob-inject", "0\n")
		h.fs.FailRead[work+"/results/oob-inject"] = true

		require.ErrorIs(t, check(t, h), replica.ErrPrecondition)
	})
}

func Test_parsePlan(t *testing.T) {
	t.Parallel()

	t.Run("no-op でない変更だけを、前後の属性と一緒に返す", func(t *testing.T) {
		t.Parallel()

		got, err := parsePlan([]byte(restorePlan(t)))
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, logsAddr, got[0].Address)
		assert.Equal(t, []string{"update"}, got[0].Actions)
		assert.JSONEq(t, `["`+subnetA+`"]`, string(got[0].Before["subnet_ids"]))
		assert.JSONEq(t, `["`+subnetA+`","`+subnetC+`"]`, string(got[0].After["subnet_ids"]))
		assert.JSONEq(t, `true`, string(got[0].Unknown["network_interface_ids"]))
		assert.Equal(t, s3Addr, got[1].Address)
	})

	t.Run("どの資源も no-op なら、変更は空（error にしない）", func(t *testing.T) {
		t.Parallel()

		got, err := parsePlan([]byte(planJSON(t, noop("aws_vpc.this"))))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, raw := range map[string]string{
		"JSON でない":                `x`,
		"空の出力":                    ``,
		"resource_changes が無い":    `{"format_version":"1.2"}`,
		"resource_changes が null": `{"resource_changes":null}`,
		"resource_changes が空":     `{"resource_changes":[]}`,
		"address の欠け":             `{"resource_changes":[{"change":{"actions":["update"]}}]}`,
		"change の欠け":              `{"resource_changes":[{"address":"a"}]}`,
		"actions の欠け":             `{"resource_changes":[{"address":"a","change":{}}]}`,
		"actions が空":              `{"resource_changes":[{"address":"a","change":{"actions":[]}}]}`,
		"要素が null":                `{"resource_changes":[null]}`,
	} {
		t.Run(name+"は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := parsePlan([]byte(raw))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_planFaults(t *testing.T) {
	t.Parallel()

	rec := testRecord()

	t.Run("2つの endpoint の関連付けを宣言へ戻す update だけなら空（向きを求めても、求めなくても）", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, planFaults(parsed(t, logsChange(), s3Change()), rec, true))
		assert.Empty(t, planFaults(parsed(t, s3Change(), noop("aws_vpc.this"), logsChange()), rec, false))
	})

	extra := func() map[string]any {
		c := logsChange()
		c["address"] = `module.private_aws_access.module.interface_endpoints.aws_vpc_endpoint.this["ecr.api"]`

		return c
	}

	for name, c := range map[string]struct {
		changes func() []map[string]any
		want    []string
	}{
		"変更が3つ":           {func() []map[string]any { return []map[string]any{logsChange(), s3Change(), extra()} }, []string{"変更が、2つの endpoint ちょうどでない"}},
		"変更が1つ":           {func() []map[string]any { return []map[string]any{logsChange(), noop(s3Addr)} }, []string{"変更が、2つの endpoint ちょうどでない"}},
		"変更が無い":           {func() []map[string]any { return []map[string]any{noop(logsAddr), noop(s3Addr)} }, []string{"変更が、2つの endpoint ちょうどでない"}},
		"別の endpoint の変更": {func() []map[string]any { return []map[string]any{extra(), s3Change()} }, []string{"変更が、2つの endpoint ちょうどでない"}},
		"同じ address が2つ":  {func() []map[string]any { return []map[string]any{logsChange(), logsChange()} }, []string{"変更が、2つの endpoint ちょうどでない"}},
		"置換（delete と create）": {func() []map[string]any {
			l := logsChange()
			inner(l)["actions"] = []string{"delete", "create"}

			return []map[string]any{l, s3Change()}
		}, []string{"in-place の update でない変更が在る"}},
		"作成": {func() []map[string]any {
			s := s3Change()
			inner(s)["actions"], inner(s)["before"] = []string{"create"}, nil

			return []map[string]any{logsChange(), s}
		}, []string{"in-place の update でない変更が在る", "関連付けのほかの属性が変わる"}},
		"policy も変わる": {func() []map[string]any {
			l := logsChange()
			inner(l)["after"].(map[string]any)["policy"] = "q"

			return []map[string]any{l, s3Change()}
		}, []string{"関連付けのほかの属性が変わる"}},
		"変更の後にだけ在る属性": {func() []map[string]any {
			s := s3Change()
			inner(s)["after"].(map[string]any)["private_dns_enabled"] = true

			return []map[string]any{logsChange(), s}
		}, []string{"関連付けのほかの属性が変わる"}},
		"変更の後の Security Group が、宣言より多い": {func() []map[string]any {
			l := logsChange()
			inner(l)["after"].(map[string]any)["security_group_ids"] = []string{logWriteSG, appSG}

			return []map[string]any{l, s3Change()}
		}, []string{"変更の後の関連付けが、宣言と違う"}},
		"変更の後の subnet が未知": {func() []map[string]any {
			l := logsChange()
			delete(inner(l)["after"].(map[string]any), "subnet_ids")
			inner(l)["after_unknown"].(map[string]any)["subnet_ids"] = true

			return []map[string]any{l, s3Change()}
		}, []string{"変更の後の関連付けが、宣言と違う"}},
		"変更の後の Route Table が空": {func() []map[string]any {
			s := s3Change()
			inner(s)["after"].(map[string]any)["route_table_ids"] = []string{}

			return []map[string]any{logsChange(), s}
		}, []string{"変更の後の関連付けが、宣言と違う"}},
	} {
		t.Run(name+"は、その点を返す（向きを求めなくても）", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, planFaults(parsed(t, c.changes()...), rec, false))
		})
	}

	for name, edit := range map[string]func(l, s map[string]any){
		"before と after の向きが逆": func(l, s map[string]any) {
			inner(l)["before"], inner(l)["after"] = inner(l)["after"], inner(l)["before"]
			inner(s)["before"], inner(s)["after"] = inner(s)["after"], inner(s)["before"]
		},
		"変更の前に、足した Security Group が無い": func(l, _ map[string]any) {
			inner(l)["before"].(map[string]any)["security_group_ids"] = []string{logWriteSG, batchSG}
		},
		"変更の前に、外した subnet が在る": func(l, _ map[string]any) {
			inner(l)["before"].(map[string]any)["subnet_ids"] = []string{subnetA, subnetC}
		},
		"変更の前に、Route Table が在る": func(_, s map[string]any) {
			inner(s)["before"].(map[string]any)["route_table_ids"] = []string{mainRoute}
		},
	} {
		t.Run(name+"なら、向きを求めたときだけ、その点を返す", func(t *testing.T) {
			t.Parallel()

			l, s := logsChange(), s3Change()
			edit(l, s)

			assert.Contains(t, planFaults(parsed(t, l, s), rec, true), "変更の前の関連付けが、帯域外に変えたとおりでない")
			assert.NotContains(t, planFaults(parsed(t, l, s), rec, false), "変更の前の関連付けが、帯域外に変えたとおりでない")
		})
	}
}

func Test_merged(t *testing.T) {
	t.Parallel()

	t.Run("2つの map の key を合わせ、元の map を変えない。nil も受ける", func(t *testing.T) {
		t.Parallel()

		a := map[string]json.RawMessage{"x": json.RawMessage(`1`)}
		b := map[string]json.RawMessage{"y": json.RawMessage(`2`)}

		assert.Len(t, merged(a, b), 2)
		assert.Len(t, a, 1)
		assert.Len(t, merged(nil, b), 1)
		assert.Empty(t, merged(nil, nil))
	})
}

func Test_anyUnknown(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]bool{
		`true`: true, `false`: false, `[false,true]`: true, `[false,false]`: false, `{"a":{"b":[true]}}`: true, `{"true":false}`: false, `{}`: false, `[]`: false, ``: false, `x`: false,
	} {
		t.Run("値が "+raw, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, anyUnknown(json.RawMessage(raw)))
		})
	}
}

func Test_compact(t *testing.T) {
	t.Parallel()

	t.Run("空白だけが違う JSON を、同じ字面にする", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, `["a","b"]`, string(compact(json.RawMessage("[ \"a\",\n\"b\" ]"))))
	})

	t.Run("JSON でない値と、無い値は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "x", string(compact(json.RawMessage("x"))))
		assert.Empty(t, compact(nil))
	})
}

func Test_planFixture(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, steps ...replicatest.TFStep) ([]change, int, string, error) {
		t.Helper()

		var out bytes.Buffer

		changes, code, err := planFixture(stageOf(t, newHarness(t, nil, steps...), fixtureArgs("oob-plan"), &out), planPath)
		assertPublic(t, out.String())

		return changes, code, out.String(), err
	}

	t.Run("差分が在れば、plan を保存して show し、no-op でない変更を返す（引数列を固定する）", func(t *testing.T) {
		t.Parallel()

		changes, code, _, err := call(t, tfPlan(planPath, 2), tfShow(planPath, restorePlan(t)))
		require.NoError(t, err)
		assert.Equal(t, 2, code)
		assert.Len(t, changes, 2)
	})

	t.Run("差分が無ければ、show を起動せずに 0 を返す", func(t *testing.T) {
		t.Parallel()

		changes, code, _, err := call(t, tfPlan(planPath, 0))
		require.NoError(t, err)
		assert.Equal(t, 0, code)
		assert.Empty(t, changes)
	})

	t.Run("plan が失敗すれば、診断の行を出して replica.ErrTerraform で、show を起動しない", func(t *testing.T) {
		t.Parallel()

		_, _, out, err := call(t, tfPlan(planPath, 1))
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, out, "診断: kind=core; exit=1\n")
	})

	t.Run("show が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		show := tfShow(planPath, "")
		show.Code = 1

		_, _, _, err := call(t, tfPlan(planPath, 2), show)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, out := range map[string]string{"空の出力": ``, "resource_changes が空": `{"resource_changes":[]}`, "JSON でない出力": `Error`} {
		t.Run("show が"+name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, _, _, err := call(t, tfPlan(planPath, 2), tfShow(planPath, out))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("terraform を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		step := tfPlan(planPath, 0)
		step.Err = replica.ErrTerraform

		_, _, _, err := call(t, step)
		require.ErrorIs(t, err, replica.ErrTerraform)

		show := tfShow(planPath, "")
		show.Err = replica.ErrTerraform

		_, _, _, err = call(t, tfPlan(planPath, 2), show)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})
}

func Test_oobPlan(t *testing.T) {
	t.Parallel()

	ready := func(t *testing.T, steps ...replicatest.TFStep) *harness {
		t.Helper()

		return newHarness(t, nil, steps...).withRecord(t, testRecord()).withResult("oob-inject", "0\n")
	}

	t.Run("帯域外の関連付けが、2つの update として差分に出れば OK", func(t *testing.T) {
		t.Parallel()

		out, err, res := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, restorePlan(t))), fixtureArgs("oob-plan"), oobPlan)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 帯域外の関連付けが、2つの endpoint の関連付けを宣言へ戻す update として plan の差分に出る\n", out)
	})

	t.Run("plan が終了コード 0（差分なし）なら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := runStage(t, ready(t, tfPlan(planPath, 0)), fixtureArgs("oob-plan"), oobPlan)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ 帯域外の関連付けが、plan の差分に出ない\n診断: kind=core; exit=0\n", out)
	})

	swappedLogs := logsChange()
	inner(swappedLogs)["before"], inner(swappedLogs)["after"] = inner(swappedLogs)["after"], inner(swappedLogs)["before"]

	replaced := logsChange()
	inner(replaced)["actions"] = []string{"delete", "create"}

	third := logsChange()
	third["address"] = "aws_security_group.consumer_app"

	for name, c := range map[string]struct {
		plan string
		want string
	}{
		"変更が3つ":                {planJSON(t, logsChange(), s3Change(), third), "変更が、2つの endpoint ちょうどでない"},
		"変更が1つだけ":              {planJSON(t, logsChange(), noop(s3Addr)), "変更が、2つの endpoint ちょうどでない"},
		"update でない action":    {planJSON(t, replaced, s3Change()), "in-place の update でない変更が在る"},
		"before と after の向きが逆": {planJSON(t, swappedLogs, s3Change()), "変更の前の関連付けが、帯域外に変えたとおりでない"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, c.plan)), fixtureArgs("oob-plan"), oobPlan)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ plan の差分が、帯域外の関連付けを宣言へ戻す update だけでない: ")
			assert.Contains(t, out, c.want)
		})
	}

	t.Run("show の出力を読めなければ replica.ErrResponse（合格にしない）", func(t *testing.T) {
		t.Parallel()

		out, err, _ := runStage(t, ready(t, tfPlan(planPath, 2), tfShow(planPath, `{"resource_changes":[]}`)), fixtureArgs("oob-plan"), oobPlan)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Empty(t, out)
	})

	t.Run("plan が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		_, err, _ := runStage(t, ready(t, tfPlan(planPath, 1)), fixtureArgs("oob-plan"), oobPlan)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, h := range map[string]func(t *testing.T) *harness{
		"oob-inject の結果が 1": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "1\n")
		},
		"oob-inject の結果が 2": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "2\n")
		},
		"oob-inject の結果が無い": func(t *testing.T) *harness { return newHarness(t, nil).withRecord(t, testRecord()) },
		"記録が無い":             func(t *testing.T) *harness { return newHarness(t, nil).withResult("oob-inject", "0\n") },
	} {
		t.Run(name+"なら、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err, _ := runStage(t, h(t), fixtureArgs("oob-plan"), oobPlan)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}
}

func Test_oobRestore(t *testing.T) {
	t.Parallel()

	ready := func(t *testing.T, steps ...replicatest.TFStep) *harness {
		t.Helper()

		return newHarness(t, nil, steps...).withRecord(t, testRecord()).withResult("oob-inject", "0\n")
	}

	t.Run("自分で取り直した plan を確かめてから、その plan だけを apply し、後の plan が差分 0 なら OK（引数列を固定する）", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 0))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, "✅ 帯域外の関連付けを apply で宣言へ戻し、戻した後の plan に差分が無い\n診断: kind=core; exit=0\n", out)
	})

	t.Run("oob-plan の保存した plan が無くても、自分の plan で戻す（-auto-approve の apply を起動しない）", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 0))
		require.NotContains(t, h.fs.Files, planPath)

		_, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.NoError(t, res)

		for _, step := range h.tf.Steps {
			assert.NotContains(t, step.Args, "-auto-approve")
			assert.NotContains(t, step.Args, planPath)
		}

		assert.Equal(t, []string{"apply", "-state=" + statePath, "-input=false", "-json", restorePath}, h.tf.Steps[2].Args)
	})

	t.Run("戻した後の plan が終了コード 2 なら NG", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 2))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, "❌ apply で戻した後の plan に、差分が残る\n診断: kind=core; exit=2\n", out)
	})

	replaced := logsChange()
	inner(replaced)["actions"] = []string{"delete", "create"}

	third := s3Change()
	third["address"] = "aws_route_table.this"

	created := s3Change()
	created["address"] = "aws_vpc_endpoint.other"
	inner(created)["actions"] = []string{"create"}

	policyToo := logsChange()
	inner(policyToo)["after"].(map[string]any)["policy"] = "q"

	for name, c := range map[string]struct {
		plan string
		want string
	}{
		"置換":              {planJSON(t, replaced, s3Change()), "in-place の update でない変更が在る"},
		"3件目の変更":          {planJSON(t, logsChange(), s3Change(), third), "変更が、2つの endpoint ちょうどでない"},
		"作成":              {planJSON(t, logsChange(), created), "変更が、2つの endpoint ちょうどでない"},
		"1つの endpoint だけ": {planJSON(t, logsChange(), noop(s3Addr)), "変更が、2つの endpoint ちょうどでない"},
		"関連付けのほかの属性":      {planJSON(t, policyToo, s3Change()), "関連付けのほかの属性が変わる"},
	} {
		t.Run("差分が"+name+"を含めば、apply せずに NG", func(t *testing.T) {
			t.Parallel()

			h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, c.plan))

			out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ 戻す plan の差分が、2つの endpoint の関連付けの update だけでないので、apply しない: "+c.want)
			assert.Equal(t, 2, h.tf.Used())
		})
	}

	t.Run("差分が無ければ（終了コード 0）、apply せずに NG", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 0))

		out, err, res := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ 帯域外の関連付けが plan の差分に出ないので、apply で戻せない\n")
	})

	t.Run("apply が失敗すれば、診断の行を出して replica.ErrTerraform で、後の plan を起動しない", func(t *testing.T) {
		t.Parallel()

		apply := tfApply(restorePath, 1)
		apply.Out = `{"type":"diagnostic","diagnostic":{"severity":"error","summary":"x","detail":"operation error EC2: ModifyVpcEndpoint, https response error StatusCode: 403, RequestID: r, api error UnauthorizedOperation: x"}}` + "\n"
		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), apply)

		out, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Contains(t, out, "operation=ModifyVpcEndpoint")
		assert.Contains(t, out, "診断: kind=core; exit=1\n")
		assert.NotContains(t, out, "✅")
	})

	t.Run("後の plan が失敗すれば replica.ErrTerraform", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), tfPlan("", 1))

		_, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	t.Run("show の出力を読めなければ replica.ErrResponse で、apply しない", func(t *testing.T) {
		t.Parallel()

		h := ready(t, tfPlan(restorePath, 2), tfShow(restorePath, `x`))

		_, err, _ := runStage(t, h, fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("terraform を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		apply := tfApply(restorePath, 0)
		apply.Err = replica.ErrTerraform

		_, err, _ := runStage(t, ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), apply), fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)

		after := tfPlan("", 0)
		after.Err = replica.ErrTerraform

		_, err, _ = runStage(t, ready(t, tfPlan(restorePath, 2), tfShow(restorePath, restorePlan(t)), tfApply(restorePath, 0), after), fixtureArgs("oob-restore"), oobRestore)
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	for name, h := range map[string]func(t *testing.T) *harness{
		"oob-inject の結果が 1": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-inject", "1\n")
		},
		"oob-inject の結果が無い": func(t *testing.T) *harness { return newHarness(t, nil).withRecord(t, testRecord()) },
		"oob-plan の結果だけが 0（oob-inject は 2）": func(t *testing.T) *harness {
			return newHarness(t, nil).withRecord(t, testRecord()).withResult("oob-plan", "0\n").withResult("oob-inject", "2\n")
		},
		"記録が無い": func(t *testing.T) *harness { return newHarness(t, nil).withResult("oob-inject", "0\n") },
	} {
		t.Run(name+"なら、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			_, err, _ := runStage(t, h(t), fixtureArgs("oob-restore"), oobRestore)
			require.ErrorIs(t, err, replica.ErrPrecondition)
		})
	}
}

func Test_oobVerify(t *testing.T) {
	t.Parallel()

	t.Run("5つの endpoint が available で、関連付けが宣言とちょうど同じなら OK（読み取りは1回）", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "✅"))
		assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
	})

	t.Run("帯域外の関連付けが残っていれば、2つの endpoint が NG", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kEndpoints] = endpointList(t, injectedEps(t))

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、宣言と違う: subnet の集合が違う、Security Group の集合が違う\n")
		assert.Contains(t, out, "❌ s3 の endpoint が、宣言と違う: Route Table の集合が違う\n")
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	t.Run("戻した後に available でない endpoint は NG", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { m["logs"]["State"] = "pending" })

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ logs の endpoint が、宣言と違う: State が available でない\n")
	})

	t.Run("endpoint の集合が宣言と違えば NG", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { delete(m, "s3") })

		out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("oob-verify"), oobVerify)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.NotContains(t, out, "✅")
	})

	for name, c := range map[string]struct {
		r    replicatest.Result
		want error
	}{
		"endpoint が 0 件":      {replicatest.Result{Out: `{"VpcEndpoints":[]}`}, replica.ErrResponse},
		"VpcEndpoints の欄が無い":  {replicatest.Result{Out: `{}`}, replica.ErrResponse},
		"VpcEndpoints が null": {replicatest.Result{Out: `{"VpcEndpoints":null}`}, replica.ErrResponse},
		"NextToken が残る":       {replicatest.Result{Out: `{"VpcEndpoints":[],"NextToken":"t"}`}, replica.ErrResponse},
		"parse できない":          {replicatest.Result{Out: `x`}, replica.ErrResponse},
		"aws の失敗":             {replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"は、error で返す（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[kEndpoints] = c.r

			out, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("oob-verify"), oobVerify)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
		})
	}

	t.Run("ID の欠けた endpoint は replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		r := withEndpoints(t, func(m map[string]map[string]any) { delete(m["logs"], "VpcEndpointId") })

		_, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("oob-verify"), oobVerify)
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("oob-verify"), oobVerify)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}
