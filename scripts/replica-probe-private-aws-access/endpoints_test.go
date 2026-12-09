package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// extraEndpoint は、宣言に無い service（sts）の interface 型の endpoint の要素。
func extraEndpoint(t *testing.T) map[string]any {
	t.Helper()

	e := ep(t, "logs")
	e["VpcEndpointId"], e["ServiceName"] = "vpce-0a000000000000009", "com.amazonaws.ap-northeast-1.sts"

	return e
}

func Test_endpoints(t *testing.T) {
	t.Parallel()

	t.Run("5つの endpoint と3つの機能の規則を確かめ、既定の資源の tag を注記に出し、引数列を固定する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, responses(t)).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("endpoints"), endpoints)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 8, strings.Count(out, "✅"))
		assert.Equal(t, 4, strings.Count(out, "⚠️"))
		assert.Contains(t, out, "⚠️ VPC の既定の Security Group は、tag tabp:run を持たない（判定に使わない）")
		assert.Contains(t, out, "⚠️ VPC の main の Route Table は、tag tabp:usecase を持つ（判定に使わない）")
		assert.Equal(t, []string{kEndpoints, kRules(imagePullSG), kRules(logWriteSG), kRules(secretReadSG), kDefaultSG, kMainRoute}, h.aws.Calls)
	})

	for name, c := range map[string]struct {
		edit func(t *testing.T, m map[string]map[string]any)
		want string
	}{
		"endpoint が4つ（欠け）": {func(_ *testing.T, m map[string]map[string]any) { delete(m, "secretsmanager") }, "宣言の service の endpoint が欠ける"},
		"endpoint が6つ（余り）": {func(t *testing.T, m map[string]map[string]any) { m["extra"] = extraEndpoint(t) }, "宣言に無い service の endpoint が在る"},
		"同じ service の endpoint が2つ": {func(t *testing.T, m map[string]map[string]any) {
			m["extra"] = extraEndpoint(t)
			m["extra"]["ServiceName"] = "com.amazonaws.ap-northeast-1.logs"
		}, "同じ service の endpoint が2つ在る"},
		"S3 が interface 型": {func(_ *testing.T, m map[string]map[string]any) { m["s3"]["VpcEndpointType"] = "Interface" }, "endpoint の型が宣言と違う"},
	} {
		t.Run(name+"なら NG で、規則を読まない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, withEndpoints(t, func(m map[string]map[string]any) { c.edit(t, m) })).withRecord(t, testRecord())

			out, err, res := runStage(t, h, stageArgs("endpoints"), endpoints)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ VPC の endpoint の集合が、宣言の service と違う: "+c.want)
			assert.Equal(t, []string{kEndpoints}, h.aws.Calls)
		})
	}

	for name, c := range map[string]struct {
		edit func(m map[string]map[string]any)
		want string
	}{
		"State が pending":           {func(m map[string]map[string]any) { m["ecr.api"]["State"] = "pending" }, "❌ ecr.api の endpoint が、宣言と違う: State が available でない"},
		"PrivateDnsEnabled が false": {func(m map[string]map[string]any) { m["ecr.dkr"]["PrivateDnsEnabled"] = false }, "❌ ecr.dkr の endpoint が、宣言と違う: private DNS が有効でない"},
		"既定の Security Group が1つ余分に付く": {func(m map[string]map[string]any) {
			m["logs"]["Groups"] = []map[string]string{{"GroupId": logWriteSG}, {"GroupId": defaultSG}}
		}, "❌ logs の endpoint が、宣言と違う: Security Group の集合が違う"},
		"別の機能の Security Group が付く": {func(m map[string]map[string]any) {
			m["secretsmanager"]["Groups"] = []map[string]string{{"GroupId": logWriteSG}}
		}, "❌ secretsmanager の endpoint が、宣言と違う: Security Group の集合が違う"},
		"subnet が1つ":                 {func(m map[string]map[string]any) { m["logs"]["SubnetIds"] = []string{subnetA} }, "❌ logs の endpoint が、宣言と違う: subnet の集合が違う"},
		"gateway 型に Route Table が無い": {func(m map[string]map[string]any) { m["s3"]["RouteTableIds"] = []string{} }, "❌ s3 の endpoint が、宣言と違う: Route Table の集合が違う"},
		"gateway 型に main の Route Table が余分に付く": {func(m map[string]map[string]any) {
			m["s3"]["RouteTableIds"] = []string{routeTable, mainRoute}
		}, "❌ s3 の endpoint が、宣言と違う: Route Table の集合が違う"},
	} {
		t.Run(name+"なら NG で、残りも確かめる", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, withEndpoints(t, c.edit)).withRecord(t, testRecord())

			out, err, res := runStage(t, h, stageArgs("endpoints"), endpoints)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, 7, strings.Count(out, "✅"))
		})
	}

	cidr := ingress("9", secretReadSG, "")
	delete(cidr, "ReferencedGroupInfo")
	cidr["CidrIpv4"] = "10.0.0.0/24"

	for name, c := range map[string]struct {
		rules []map[string]any
		want  string
	}{
		"ingress に CIDR の規則":            {[]map[string]any{ingress("5", secretReadSG, appSG), cidr}, "Security Group の参照の tcp 443 でない ingress が在る"},
		"egress が1本":                    {[]map[string]any{ingress("5", secretReadSG, appSG), {"SecurityGroupRuleId": "sgr-9", "GroupId": secretReadSG, "IsEgress": true, "IpProtocol": "-1", "CidrIpv4": "0.0.0.0/0"}}, "egress の規則を持つ"},
		"secret_read に batch の規則":       {[]map[string]any{ingress("5", secretReadSG, appSG), ingress("9", secretReadSG, batchSG)}, "ingress の参照先が、その機能を使う消費者の集合と違う"},
		"ingress が別の Security Group から": {[]map[string]any{ingress("5", secretReadSG, defaultSG)}, "ingress の参照先が、その機能を使う消費者の集合と違う"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[kRules(secretReadSG)] = ruleList(t, c.rules...)

			out, err, res := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("endpoints"), endpoints)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ secret_read の endpoint の Security Group の規則が、宣言と違う: ")
			assert.Contains(t, out, c.want)
			assert.Equal(t, 7, strings.Count(out, "✅"))
		})
	}

	for name, c := range map[string]struct {
		key string
		r   replicatest.Result
	}{
		"endpoint が 0 件":           {kEndpoints, replicatest.Result{Out: `{"VpcEndpoints":[]}`}},
		"VpcEndpoints の欄が無い":       {kEndpoints, replicatest.Result{Out: `{}`}},
		"endpoint の一覧に NextToken":  {kEndpoints, replicatest.Result{Out: `{"VpcEndpoints":[],"NextToken":"t"}`}},
		"規則が 0 件":                  {kRules(logWriteSG), replicatest.Result{Out: `{"SecurityGroupRules":[]}`}},
		"規則の一覧を parse できない":        {kRules(secretReadSG), replicatest.Result{Out: `x`}},
		"既定の Security Group が 0 件": {kDefaultSG, replicatest.Result{Out: `{"SecurityGroups":[]}`}},
		"main の Route Table の欄が無い": {kMainRoute, replicatest.Result{Out: `{}`}},
	} {
		t.Run(name+"なら replica.ErrResponse（合格にしない）", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[c.key] = c.r

			_, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("endpoints"), endpoints)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("別の Security Group の規則が混ざれば replica.ErrResponse で、error の文に規則の ID を入れない", func(t *testing.T) {
		t.Parallel()

		r := responses(t)
		r[kRules(logWriteSG)] = ruleList(t, ingress("3", logWriteSG, appSG), ingress("9", defaultSG, batchSG))

		out, err, _ := runStage(t, newHarness(t, r).withRecord(t, testRecord()), stageArgs("endpoints"), endpoints)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.NotContains(t, err.Error(), "sgr-")
		assert.NotContains(t, out, "❌")
	})

	for _, key := range []string{kEndpoints, kRules(imagePullSG), kDefaultSG, kMainRoute} {
		t.Run("aws の失敗（"+strings.Fields(key)[1]+"）は replica.ErrAWS で、後の要求を打たない", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[key] = replicatest.CLIFailure("\nAn error occurred (UnauthorizedOperation) when calling the X operation: x\n")
			h := newHarness(t, r).withRecord(t, testRecord())

			_, err, _ := runStage(t, h, stageArgs("endpoints"), endpoints)
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Equal(t, key, h.aws.Calls[len(h.aws.Calls)-1])
		})
	}

	t.Run("記録が無ければ aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("endpoints"), endpoints)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_sameSet(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b []string
		want bool
	}{
		"並びの違う同じ集合":     {[]string{"a", "b"}, []string{"b", "a"}, true},
		"どちらも空（nil と空）": {nil, []string{}, true},
		"片方が1つ多い":       {[]string{"a", "b"}, []string{"a"}, false},
		"片方が空":          {[]string{}, []string{"a"}, false},
		"同じ数で要素が違う":     {[]string{"a", "b"}, []string{"a", "c"}, false},
		"重なりを持つ（両方）":    {[]string{"a", "a"}, []string{"a", "a"}, false},
		"重なりを畳むと同じ":     {[]string{"a", "a"}, []string{"a"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, sameSet(c.a, c.b))
		})
	}
}

func Test_services(t *testing.T) {
	t.Parallel()

	t.Run("interface 型の4つ、gateway 型の順", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"ecr.api", "ecr.dkr", "logs", "secretsmanager", "s3"}, services())
	})
}

func Test_byService(t *testing.T) {
	t.Parallel()

	good := func() []endpoint {
		return []endpoint{
			{ID: "1", Service: "com.amazonaws.ap-northeast-1.ecr.api", Type: "Interface"}, {ID: "2", Service: "com.amazonaws.ap-northeast-1.ecr.dkr", Type: "Interface"},
			{ID: "3", Service: "com.amazonaws.ap-northeast-1.logs", Type: "Interface"}, {ID: "4", Service: "com.amazonaws.ap-northeast-1.secretsmanager", Type: "Interface"},
			{ID: "5", Service: "com.amazonaws.ap-northeast-1.s3", Type: "Gateway"},
		}
	}

	t.Run("宣言の5つちょうどなら、service の名前で引ける", func(t *testing.T) {
		t.Parallel()

		by, reason := byService(good(), region)
		require.Empty(t, reason)
		require.Len(t, by, 5)
		assert.Equal(t, "3", by["logs"].ID)
		assert.Equal(t, "5", by["s3"].ID)
	})

	for name, c := range map[string]struct {
		edit func(eps []endpoint) []endpoint
		want string
	}{
		"欠け":  {func(eps []endpoint) []endpoint { return eps[:4] }, "宣言の service の endpoint が欠ける"},
		"0 件": {func([]endpoint) []endpoint { return nil }, "宣言の service の endpoint が欠ける"},
		"余り（宣言に無い service）": {func(eps []endpoint) []endpoint {
			return append(eps, endpoint{Service: "com.amazonaws.ap-northeast-1.sts", Type: "Interface"})
		}, "宣言に無い service の endpoint が在る"},
		"service の重複":         {func(eps []endpoint) []endpoint { return append(eps, eps[2]) }, "同じ service の endpoint が2つ在る"},
		"重複で数だけ合う":            {func(eps []endpoint) []endpoint { eps[3] = eps[2]; return eps }, "同じ service の endpoint が2つ在る"},
		"別の region の service": {func(eps []endpoint) []endpoint { eps[2].Service = "com.amazonaws.us-east-1.logs"; return eps }, "宣言に無い service の endpoint が在る"},
		"接頭辞の無い service の名前":  {func(eps []endpoint) []endpoint { eps[2].Service = "logs"; return eps }, "宣言に無い service の endpoint が在る"},
		"interface 型の S3":     {func(eps []endpoint) []endpoint { eps[4].Type = "Interface"; return eps }, "endpoint の型が宣言と違う"},
		"gateway 型の logs":     {func(eps []endpoint) []endpoint { eps[2].Type = "Gateway"; return eps }, "endpoint の型が宣言と違う"},
	} {
		t.Run(name+"は、理由を返す", func(t *testing.T) {
			t.Parallel()

			by, reason := byService(c.edit(good()), region)
			assert.Nil(t, by)
			assert.Equal(t, c.want, reason)
		})
	}
}

func Test_declared(t *testing.T) {
	t.Parallel()

	rec := testRecord()

	for service, want := range map[string]association{
		"ecr.api":        {Subnets: []string{subnetA, subnetC}, Groups: []string{imagePullSG}, Routes: []string{}},
		"ecr.dkr":        {Subnets: []string{subnetA, subnetC}, Groups: []string{imagePullSG}, Routes: []string{}},
		"logs":           {Subnets: []string{subnetA, subnetC}, Groups: []string{logWriteSG}, Routes: []string{}},
		"secretsmanager": {Subnets: []string{subnetA, subnetC}, Groups: []string{secretReadSG}, Routes: []string{}},
		"s3":             {Subnets: []string{}, Groups: []string{}, Routes: []string{routeTable}},
	} {
		t.Run(service+" の関連付けを、記録の ID で返す", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, declared(rec, service))
		})
	}
}

func Test_associationFaults(t *testing.T) {
	t.Parallel()

	want := association{Subnets: []string{subnetA, subnetC}, Groups: []string{logWriteSG}, Routes: []string{}}
	good := func() endpoint {
		return endpoint{Type: "Interface", State: "available", PrivateDNS: true, Subnets: []string{subnetC, subnetA}, Groups: []string{logWriteSG}, Routes: []string{}}
	}

	t.Run("available で、関連付けが同じ集合なら空（並びは見ない）", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, associationFaults(good(), want))
	})

	t.Run("gateway 型は private DNS を見ない", func(t *testing.T) {
		t.Parallel()

		gw := endpoint{Type: "Gateway", State: "available", Subnets: []string{}, Groups: []string{}, Routes: []string{routeTable}}
		assert.Empty(t, associationFaults(gw, association{Routes: []string{routeTable}}))
	})

	for name, c := range map[string]struct {
		edit func(ep *endpoint)
		want []string
	}{
		"State が pending":    {func(ep *endpoint) { ep.State = "pending" }, []string{"State が available でない"}},
		"private DNS が無効":    {func(ep *endpoint) { ep.PrivateDNS = false }, []string{"private DNS が有効でない"}},
		"subnet が欠ける":        {func(ep *endpoint) { ep.Subnets = []string{subnetA} }, []string{"subnet の集合が違う"}},
		"Security Group が余る": {func(ep *endpoint) { ep.Groups = append(ep.Groups, defaultSG) }, []string{"Security Group の集合が違う"}},
		"Security Group が無い": {func(ep *endpoint) { ep.Groups = []string{} }, []string{"Security Group の集合が違う"}},
		"Route Table が付く":    {func(ep *endpoint) { ep.Routes = []string{routeTable} }, []string{"Route Table の集合が違う"}},
		"2つが違う":              {func(ep *endpoint) { ep.State, ep.Subnets = "deleting", nil }, []string{"State が available でない", "subnet の集合が違う"}},
	} {
		t.Run(name+"は、その点を返す", func(t *testing.T) {
			t.Parallel()

			ep := good()
			c.edit(&ep)
			assert.Equal(t, c.want, associationFaults(ep, want))
		})
	}
}

func Test_checkAssociations(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, m map[string]map[string]any) map[string]endpoint {
		t.Helper()

		list, err := readEndpoints(fake(t, kEndpoints, endpointList(t, m)), region, vpcID)
		require.NoError(t, err)

		by, reason := byService(list, region)
		require.Empty(t, reason)

		return by
	}

	t.Run("宣言どおりなら、service ごとに確かめを1つずつ出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		checkAssociations(r, read(t, eps(t)), testRecord())
		require.NoError(t, r.Result())
		assert.Equal(t, 5, r.Checks())
		assert.Contains(t, out.String(), "✅ s3 の endpoint は available で、関連付けは宣言とちょうど同じ\n")
	})

	t.Run("1つが違えば、その service だけを NG にする", func(t *testing.T) {
		t.Parallel()

		m := eps(t)
		m["logs"]["SubnetIds"] = []string{subnetA}

		var out bytes.Buffer

		r := replica.NewReport(&out)
		checkAssociations(r, read(t, m), testRecord())
		require.ErrorIs(t, r.Result(), replica.ErrNG)
		assert.Equal(t, 5, r.Checks())
		assert.Equal(t, 1, strings.Count(out.String(), "❌"))
		assert.Contains(t, out.String(), "❌ logs の endpoint が、宣言と違う: subnet の集合が違う\n")
	})
}

func Test_ruleFaults(t *testing.T) {
	t.Parallel()

	in := func(source string) rule { return rule{Protocol: "tcp", From: 443, To: 443, Source: source} }
	sources := []string{appSG, batchSG}

	t.Run("消費者の1つずつからの tcp 443 の ingress だけなら空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, ruleFaults([]rule{in(batchSG), in(appSG)}, sources))
	})

	for name, c := range map[string]struct {
		rules []rule
		want  []string
	}{
		"egress を持つ":         {[]rule{in(appSG), in(batchSG), {Egress: true, Protocol: "-1", From: -1, To: -1, Open: true}}, []string{"egress の規則を持つ"}},
		"消費者が1つ欠ける":          {[]rule{in(appSG)}, []string{"ingress の参照先が、その機能を使う消費者の集合と違う"}},
		"消費者でない参照先が余る":       {[]rule{in(appSG), in(batchSG), in(defaultSG)}, []string{"ingress の参照先が、その機能を使う消費者の集合と違う"}},
		"同じ消費者から2本":          {[]rule{in(appSG), in(appSG)}, []string{"ingress の参照先が、その機能を使う消費者の集合と違う"}},
		"port が 443 でない":     {[]rule{in(appSG), {Protocol: "tcp", From: 80, To: 443, Source: batchSG}}, []string{"Security Group の参照の tcp 443 でない ingress が在る"}},
		"port の範囲が広い":        {[]rule{in(appSG), {Protocol: "tcp", From: 443, To: 444, Source: batchSG}}, []string{"Security Group の参照の tcp 443 でない ingress が在る"}},
		"protocol が tcp でない": {[]rule{in(appSG), {Protocol: "-1", From: -1, To: -1, Source: batchSG}}, []string{"Security Group の参照の tcp 443 でない ingress が在る"}},
		"参照に CIDR も付く":       {[]rule{in(appSG), {Protocol: "tcp", From: 443, To: 443, Source: batchSG, Open: true}}, []string{"Security Group の参照の tcp 443 でない ingress が在る"}},
		"CIDR だけの ingress": {[]rule{in(appSG), in(batchSG), {Protocol: "tcp", From: 443, To: 443, Open: true}}, []string{
			"Security Group の参照の tcp 443 でない ingress が在る", "ingress の参照先が、その機能を使う消費者の集合と違う",
		}},
		"規則が egress だけ": {[]rule{{Egress: true}}, []string{"egress の規則を持つ", "ingress の参照先が、その機能を使う消費者の集合と違う"}},
	} {
		t.Run(name+"は、その点を返す", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, ruleFaults(c.rules, sources))
		})
	}
}

func Test_implicitNotes(t *testing.T) {
	t.Parallel()

	t.Run("2つの資源の、2つの tag の有無を、確かめに数えない注記で出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		s := stageOf(t, newHarness(t, responses(t)), stageArgs("endpoints"), &out)
		require.NoError(t, implicitNotes(s, vpcID))
		assert.Equal(t, 0, s.Report.Checks())
		assert.Equal(t, ""+
			"⚠️ VPC の既定の Security Group は、tag tabp:run を持たない（判定に使わない）\n"+
			"⚠️ VPC の既定の Security Group は、tag tabp:usecase を持たない（判定に使わない）\n"+
			"⚠️ VPC の main の Route Table は、tag tabp:run を持つ（判定に使わない）\n"+
			"⚠️ VPC の main の Route Table は、tag tabp:usecase を持つ（判定に使わない）\n", out.String())
	})

	for name, c := range map[string]struct {
		key  string
		r    replicatest.Result
		want error
	}{
		"既定の Security Group を読めない応答": {kDefaultSG, replicatest.Result{Out: `{"SecurityGroups":null}`}, replica.ErrResponse},
		"main の Route Table が2つ":     {kMainRoute, replicatest.Result{Out: `{"RouteTables":[{"RouteTableId":"` + mainRoute + `","VpcId":"` + vpcID + `"},{"RouteTableId":"` + routeTable + `","VpcId":"` + vpcID + `"}]}`}, replica.ErrResponse},
		"aws の失敗":                    {kDefaultSG, replicatest.Result{Err: replica.ErrAWS}, replica.ErrAWS},
	} {
		t.Run(name+"は、error で返す", func(t *testing.T) {
			t.Parallel()

			r := responses(t)
			r[c.key] = c.r

			var out bytes.Buffer

			require.ErrorIs(t, implicitNotes(stageOf(t, newHarness(t, r), stageArgs("endpoints"), &out), vpcID), c.want)
		})
	}
}
