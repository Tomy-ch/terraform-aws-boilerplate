package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const networkJSON = `{"usecase":"private-aws-access","name_prefix":"itpa","project_max_length":16,"fixture_vars":[],
"kinds":{
"vpc":{"id_outputs":["vpc_id"],"delete":"none"},
"subnet":{"id_outputs":["subnet_a_id","subnet_c_id"],"delete":"none"},
"route-table":{"id_outputs":["route_table_id"],"delete":"none"},
"security-group":{"id_outputs":["app_security_group_id","endpoint_security_group_id"],"delete":"none"},
"vpc-endpoint":{"count":2,"delete":"none"},
"sns-topic":{"names":[{"name":"sandbox-notify","output":"notify_topic_name"}],"delete":"none"}},
"residue":[],"probes":["endpoints"],"destroy":["clean"]}`

// 合成の値。ID で見分ける種類の、この run の資源と、VPC が一緒に作るもの（main の Route Table と default の Security Group）。
const (
	netRun       = "itpa1a2b3c"
	netPast      = "itpa9z8y7x"
	netUsecase   = "private-aws-access"
	netVPC       = "vpc-0a000000000000001"
	netOtherVPC  = "vpc-0a000000000000002"
	netSubnetA   = "subnet-0a000000000000001"
	netSubnetC   = "subnet-0a000000000000002"
	netRoutes    = "rtb-0a000000000000001"
	netMainRoute = "rtb-0d000000000000001"
	netAppSG     = "sg-0a000000000000001"
	netEndSG     = "sg-0a000000000000002"
	netDefaultSG = "sg-0d000000000000001"
	netEndpointA = "vpce-0a000000000000001"
	netEndpointB = "vpce-0a000000000000002"
	netStray     = "0f000000000000009"
	netTopic     = netRun + "-sandbox-notify"
	topicsKey    = "sns list-topics --region " + region + " --output json"
)

var netKinds = []string{"vpc", "subnet", "route-table", "security-group", "vpc-endpoint"}

var netForbidden = []string{netRun, netPast, "itpa", "vpc-0", "subnet-0", "rtb-0", "sg-0", "vpce-0", "notify", netUsecase}

func assertNetPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, append(netForbidden, forbidden...)...)
}

func networkDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(networkJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func netKind(t *testing.T, name string) replica.Kind {
	t.Helper()

	k, ok := replica.LookupKind(name)
	require.True(t, ok, name)

	return k
}

func netRecord() replica.Record {
	return replica.Record{
		Project: netRun, Region: region,
		Resources: map[string][]string{
			"vpc": {netVPC}, "subnet": {netSubnetA, netSubnetC}, "route-table": {netRoutes}, "security-group": {netAppSG, netEndSG},
			"vpc-endpoint": {}, "sns-topic": {netTopic},
		},
		Outputs: map[string]string{
			"vpc_id": netVPC, "subnet_a_id": netSubnetA, "subnet_c_id": netSubnetC, "route_table_id": netRoutes,
			"app_security_group_id": netAppSG, "endpoint_security_group_id": netEndSG, "notify_topic_name": netTopic,
		},
	}
}

// tagKey・memberKey・idKey は、偽の aws が、引数の全部が合う要求にだけ答える key。
func tagKey(kind string) string {
	return "ec2 " + ec2Calls[kind].op + " --filters Name=tag:tabp:usecase,Values=" + netUsecase + " --region " + region + " --output json"
}

func memberKey(kind, vpc string) string {
	return "ec2 " + ec2Calls[kind].op + " --filters Name=vpc-id,Values=" + vpc + " --region " + region + " --output json"
}

func idKey(kind, id string) string {
	return "ec2 " + ec2Calls[kind].op + " " + ec2Calls[kind].flag + " " + id + " --region " + region + " --output json"
}

// netElement は、describe の応答の1つの要素。run が空なら Tags の欄を持たない。extra は欄を上書きし、値が nil の欄は消す。
func netElement(kind, id, run string, extra map[string]any) map[string]any {
	e := map[string]any{"VpcId": netVPC}
	e[ec2Calls[kind].id] = id

	if run != "" {
		e["Tags"] = []map[string]string{{"Key": "tabp:usecase", "Value": netUsecase}, {"Key": "tabp:run", "Value": run}}
	}

	switch kind {
	case "security-group":
		e["GroupName"] = "app"
	case "route-table":
		e["Associations"] = []map[string]any{{"Main": false}}
	case "vpc-endpoint":
		e["State"] = "available"
	}

	for name, value := range extra {
		if value == nil {
			delete(e, name)
		} else {
			e[name] = value
		}
	}

	return e
}

func netList(t *testing.T, kind string, elements ...map[string]any) replicatest.Result {
	t.Helper()

	if elements == nil {
		elements = []map[string]any{}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{ec2Calls[kind].list: elements})}
}

func topics(t *testing.T, names ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, n := range names {
		list = append(list, map[string]string{"TopicArn": "arn:aws:sns:" + region + ":111111111111:" + n})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Topics": list})}
}

func rejected(code, operation string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the " + operation + " operation: x\n")
}

func mainRoute() map[string]any {
	return netElement("route-table", netMainRoute, "", map[string]any{"Associations": []map[string]any{{"Main": true}}})
}

func defaultSG() map[string]any {
	return netElement("security-group", netDefaultSG, "", map[string]any{"GroupName": "default"})
}

// netApplied は、apply の直後の応答: tag の列挙は fixture の資源だけ、所属の列挙は、それに VPC が一緒に作る main の
// Route Table と default の Security Group（どちらも tag を持たない）が加わる。
func netApplied(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	subnets := []map[string]any{netElement("subnet", netSubnetA, netRun, nil), netElement("subnet", netSubnetC, netRun, nil)}
	routes := netElement("route-table", netRoutes, netRun, nil)
	groups := []map[string]any{netElement("security-group", netAppSG, netRun, nil), netElement("security-group", netEndSG, netRun, nil)}
	endpoints := []map[string]any{netElement("vpc-endpoint", netEndpointA, netRun, nil), netElement("vpc-endpoint", netEndpointB, netRun, nil)}

	return map[string]replicatest.Result{
		topicsKey:                           topics(t, "tabp-sandbox-notify", netTopic),
		tagKey("vpc"):                       netList(t, "vpc", netElement("vpc", netVPC, netRun, nil)),
		tagKey("subnet"):                    netList(t, "subnet", subnets...),
		memberKey("subnet", netVPC):         netList(t, "subnet", subnets...),
		tagKey("route-table"):               netList(t, "route-table", routes),
		memberKey("route-table", netVPC):    netList(t, "route-table", routes, mainRoute()),
		tagKey("security-group"):            netList(t, "security-group", groups...),
		memberKey("security-group", netVPC): netList(t, "security-group", append(groups, defaultSG())...),
		tagKey("vpc-endpoint"):              netList(t, "vpc-endpoint", endpoints...),
		memberKey("vpc-endpoint", netVPC):   netList(t, "vpc-endpoint", endpoints...),
	}
}

// netDestroyed は、destroy の直後の応答: tag の列挙も、記録の VPC の所属の列挙も空で、記録の ID と、正の対照が見た endpoint の
// ID は、どれも、その種類の NotFound の code で拒まれる。
func netDestroyed(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := map[string]replicatest.Result{topicsKey: topics(t, "tabp-sandbox-notify")}

	for _, kind := range netKinds {
		r[tagKey(kind)] = netList(t, kind)

		if kind != "vpc" {
			r[memberKey(kind, netVPC)] = netList(t, kind)
		}
	}

	for kind, ids := range map[string][]string{
		"vpc": {netVPC}, "subnet": {netSubnetA, netSubnetC}, "route-table": {netRoutes}, "security-group": {netAppSG, netEndSG},
		"vpc-endpoint": {netEndpointA, netEndpointB},
	} {
		for _, id := range ids {
			r[idKey(kind, id)] = rejected(ec2Calls[kind].notFound[0], ec2Calls[kind].operation)
		}
	}

	return r
}

// otherRegion は、ほかのケースの region と違う値（region の決め打ちを見分ける）。
const otherRegion = "eu-west-1"

// ec2Literals は、種類ごとの、describe の操作・aws CLI が失敗の文に書く操作の名前・ID を名指す引数・「無い」と読む code と、
// 形に当たる ID。本体の表（ec2Calls）から作らず、字面で持つ。
var ec2Literals = map[string]struct {
	op, operation, flag, id string
	notFound                []string
}{
	"vpc":            {"describe-vpcs", "DescribeVpcs", "--vpc-ids", "vpc-0b000000000000007", []string{"InvalidVpcID.NotFound"}},
	"subnet":         {"describe-subnets", "DescribeSubnets", "--subnet-ids", "subnet-0b000000000000007", []string{"InvalidSubnetID.NotFound", "InvalidSubnetId.NotFound"}},
	"route-table":    {"describe-route-tables", "DescribeRouteTables", "--route-table-ids", "rtb-0b000000000000007", []string{"InvalidRouteTableID.NotFound"}},
	"security-group": {"describe-security-groups", "DescribeSecurityGroups", "--group-ids", "sg-0b000000000000007", []string{"InvalidGroup.NotFound"}},
	"vpc-endpoint": {
		"describe-vpc-endpoints", "DescribeVpcEndpoints", "--vpc-endpoint-ids", "vpce-0b000000000000007",
		[]string{"InvalidVpcEndpointId.NotFound", "InvalidVpcEndpoint.NotFound"},
	},
}

const vpcOnlyJSON = `{"usecase":"private-aws-access","name_prefix":"itpa","project_max_length":16,"fixture_vars":[],
"kinds":{"vpc":{"id_outputs":["vpc_id"],"delete":"none"}},
"residue":[],"probes":["endpoints"],"destroy":["clean"]}`

func vpcOnlyDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(vpcOnlyJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func vpcOnlyRecord() replica.Record {
	return replica.Record{
		Project: netRun, Region: region, Resources: map[string][]string{"vpc": {netVPC}}, Outputs: map[string]string{"vpc_id": netVPC},
	}
}

func observedJSON(t *testing.T, ids ...string) []byte {
	t.Helper()

	return []byte(toJSON(t, observedFile{Project: netRun, Resources: map[string][]string{"vpc-endpoint": ids}}))
}

var (
	observedPath  = filepath.Join(work, replica.ObservedFile)
	netRecordPath = filepath.Join(work, replica.RecordFile)
	netPresent    = filepath.Join(work, replica.ResultsDir, replica.StepPresent)
)

func netHarness(t *testing.T, responses map[string]replicatest.Result) *harness {
	t.Helper()

	h := newHarness(t, responses)
	h.fs.Files["decl.json"] = []byte(networkJSON)

	return h
}

// proven は、この run の記録と、正の対照の結果 0 と、正の対照が見た endpoint の ID の一覧を置く。
func (h *harness) proven(t *testing.T) *harness {
	t.Helper()

	h.fs.Files[netRecordPath] = []byte(toJSON(t, netRecord()))
	h.fs.Files[netPresent] = []byte("0\n")
	h.fs.Files[provenPath] = fingerprintOf(networkDecl(t), region)
	h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB)

	return h
}

func runNet(t *testing.T, h *harness, mode string, step func(j *job) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	o := awsOpts(mode)
	o.run = netRun
	j := newJob(o, networkDecl(t), h.d, &out)
	err := step(j)
	assertNetPublic(t, out.String())

	return out.String(), err, j.r.Result()
}

func netArgs(mode string) []string {
	return []string{mode, "-decl", "decl.json", "-region", region, "-run", netRun, "-work", work}
}

// items は、ID の列から、この run の tag を持つ資源（endpoint は available）を組む。
func items(ids ...string) []ec2Item {
	out := make([]ec2Item, 0, len(ids))

	for _, id := range ids {
		it := ec2Item{id: id, vpc: netVPC, tags: map[string]string{"tabp:usecase": netUsecase, "tabp:run": netRun}}
		if strings.HasPrefix(id, "vpce-") {
			it.state = "available"
		}

		out = append(out, it)
	}

	return out
}

func appliedInventory() inventory {
	untagged := func(id string) ec2Item {
		return ec2Item{id: id, vpc: netVPC, tags: map[string]string{}, implicit: true}
	}

	return inventory{
		topics: []string{netTopic},
		tagged: map[string][]ec2Item{
			"vpc": items(netVPC), "subnet": items(netSubnetA, netSubnetC), "route-table": items(netRoutes),
			"security-group": items(netAppSG, netEndSG), "vpc-endpoint": items(netEndpointA, netEndpointB),
		},
		members: map[string][]ec2Item{
			"subnet": items(netSubnetA, netSubnetC), "route-table": append(items(netRoutes), untagged(netMainRoute)),
			"security-group": append(items(netAppSG, netEndSG), untagged(netDefaultSG)), "vpc-endpoint": items(netEndpointA, netEndpointB),
		},
	}
}

func destroyedInventory() inventory {
	return inventory{tagged: map[string][]ec2Item{}, members: map[string][]ec2Item{}}
}

func Test_idKinds(t *testing.T) {
	t.Parallel()

	names := func(d declaration) []string {
		var out []string
		for _, k := range idKinds(d) {
			out = append(out, k.Name)
		}

		return out
	}

	assert.Equal(t, netKinds, names(networkDecl(t)), "種類の表の順で、VPC が先")
	assert.Empty(t, names(testDecl(t)), "鍵は ID で見分ける種類に入れない")
	assert.Empty(t, names(noDeleteDecl(t)))

	t.Run("describe の表は、種類の表の ID で見分ける種類とちょうど同じ種類に在る", func(t *testing.T) {
		t.Parallel()

		var want []string

		for _, k := range replica.Kinds() {
			if k.IDPattern() != nil {
				want = append(want, k.Name)
			}
		}

		var got []string
		for name := range ec2Calls {
			got = append(got, name)
		}

		assert.ElementsMatch(t, want, got)
		assert.Equal(t, want, netKinds)
	})
}

func Test_parseEC2(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, kind string, body map[string]any) ([]ec2Item, error) {
		t.Helper()

		return parseEC2([]byte(toJSON(t, body)), netKind(t, kind))
	}

	t.Run("ID・VPC・tag と、種類ごとの欄を読む", func(t *testing.T) {
		t.Parallel()

		tags := map[string]string{"tabp:usecase": netUsecase, "tabp:run": netRun}

		for kind, c := range map[string]struct {
			element map[string]any
			want    ec2Item
		}{
			"vpc":            {netElement("vpc", netVPC, netRun, nil), ec2Item{id: netVPC, vpc: netVPC, tags: tags}},
			"subnet":         {netElement("subnet", netSubnetA, netRun, nil), ec2Item{id: netSubnetA, vpc: netVPC, tags: tags}},
			"route-table":    {mainRoute(), ec2Item{id: netMainRoute, vpc: netVPC, tags: map[string]string{}, implicit: true}},
			"security-group": {defaultSG(), ec2Item{id: netDefaultSG, vpc: netVPC, tags: map[string]string{}, implicit: true}},
			"vpc-endpoint": {
				netElement("vpc-endpoint", netEndpointA, netRun, map[string]any{"State": "deleting"}),
				ec2Item{id: netEndpointA, vpc: netVPC, tags: tags, state: "deleting"},
			},
		} {
			got, err := parse(t, kind, map[string]any{ec2Calls[kind].list: []any{c.element}})
			require.NoError(t, err, kind)
			assert.Equal(t, []ec2Item{c.want}, got, kind)
		}
	})

	t.Run("VPC が一緒に作るものの印は、名前が default の Security Group と、main の関連付けを持つ Route Table にだけ付く", func(t *testing.T) {
		t.Parallel()

		groups, err := parse(t, "security-group", map[string]any{"SecurityGroups": []any{
			netElement("security-group", netAppSG, netRun, nil), netElement("security-group", netEndSG, "", map[string]any{"GroupName": "Default"}),
		}})
		require.NoError(t, err)
		assert.False(t, groups[0].implicit)
		assert.False(t, groups[1].implicit, "大文字の Default は予約の名前でない")

		routes, err := parse(t, "route-table", map[string]any{"RouteTables": []any{
			netElement("route-table", netRoutes, netRun, nil),
			netElement("route-table", netMainRoute, "", map[string]any{"Associations": []map[string]any{{"Main": false}, {"Main": true}}}),
			netElement("route-table", "rtb-"+netStray, "", map[string]any{"Associations": nil}),
		}})
		require.NoError(t, err)
		assert.Equal(t, []bool{false, true, false}, []bool{routes[0].implicit, routes[1].implicit, routes[2].implicit})
	})

	t.Run("空の list は、空の成功", func(t *testing.T) {
		t.Parallel()

		for _, kind := range netKinds {
			got, err := parse(t, kind, map[string]any{ec2Calls[kind].list: []any{}})
			require.NoError(t, err, kind)
			assert.Empty(t, got, kind)
		}
	})

	for _, kind := range netKinds {
		list, id := ec2Calls[kind].list, ec2Calls[kind].id
		element := func(extra map[string]any) []any { return []any{netElement(kind, sampleID(kind), netRun, extra)} }

		cases := map[string]map[string]any{
			"list の欄が無い":          {},
			"list の欄が null":       {list: nil},
			"list の欄が配列でない":       {list: "x"},
			"別の種類の list の欄":       {"Reservations": []any{}},
			"NextToken が空でない":     {list: []any{}, "NextToken": "x"},
			"NextToken が在って null": {list: []any{}, "NextToken": nil},
			"nextToken が空でない":     {list: []any{}, "nextToken": "x"},
			"ID が無い":              {list: element(map[string]any{id: nil})},
			"ID が文字列でない":          {list: element(map[string]any{id: 1})},
			"ID が種類の形の外":          {list: element(map[string]any{id: "x-0a000000000000001"})},
			"ID が大文字":             {list: element(map[string]any{id: strings.ToUpper(sampleID(kind))})},
			"同じ ID が2つ":           {list: append(element(nil), element(nil)...)},
			"Tags が null":         {list: element(map[string]any{"Tags": []any(nil)})},
			"Tags が配列でない":         {list: element(map[string]any{"Tags": map[string]string{"tabp:run": netRun}})},
			"tag の Key が無い":       {list: element(map[string]any{"Tags": []map[string]string{{"Value": netRun}}})},
			"tag の Value が無い":     {list: element(map[string]any{"Tags": []map[string]string{{"Key": "tabp:run"}}})},
			"同じ Key の tag が2つ":    {list: element(map[string]any{"Tags": []map[string]string{{"Key": "tabp:run", "Value": netRun}, {"Key": "tabp:run", "Value": netPast}}})},
			"要素が object でない":      {list: []any{"x"}},
			"続きの頁の欄の型が違う（Marker）": {list: []any{}, "Marker": 1},
		}

		if kind != "vpc" {
			cases["VpcId が無い"] = map[string]any{list: element(map[string]any{"VpcId": nil})}
			cases["VpcId が VPC の ID の形の外"] = map[string]any{list: element(map[string]any{"VpcId": "vpce-0a000000000000001"})}
		}

		switch kind {
		case "security-group":
			cases["GroupName が無い"] = map[string]any{list: element(map[string]any{"GroupName": nil})}
			cases["GroupName が空"] = map[string]any{list: element(map[string]any{"GroupName": ""})}
		case "route-table":
			cases["Associations が null"] = map[string]any{list: element(map[string]any{"Associations": []any(nil)})}
			cases["Associations が配列でない"] = map[string]any{list: element(map[string]any{"Associations": true})}
			cases["関連付けの Main が無い"] = map[string]any{list: element(map[string]any{"Associations": []map[string]any{{"SubnetId": netSubnetA}}})}
		case "vpc-endpoint":
			cases["State が無い"] = map[string]any{list: element(map[string]any{"State": nil})}
			cases["State が空"] = map[string]any{list: element(map[string]any{"State": ""})}
		}

		for name, body := range cases {
			t.Run(kind+" の、"+name+"応答は replica.ErrResponse", func(t *testing.T) {
				t.Parallel()

				got, err := parse(t, kind, body)
				require.ErrorIs(t, err, replica.ErrResponse)
				assert.Nil(t, got)
			})
		}

		t.Run(kind+" の、JSON でない応答と空の応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			for _, raw := range []string{"", "x", "[]", "null"} {
				_, err := parseEC2([]byte(raw), netKind(t, kind))
				require.ErrorIs(t, err, replica.ErrResponse, raw)
			}
		})
	}

	t.Run("Tags の欄の無い資源は、tag を持たない", func(t *testing.T) {
		t.Parallel()

		got, err := parse(t, "subnet", map[string]any{"Subnets": []any{netElement("subnet", netSubnetA, "", nil)}})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{}, got[0].tags)
	})
}

func sampleID(kind string) string {
	return map[string]string{"vpc": netVPC, "subnet": netSubnetA, "route-table": netRoutes, "security-group": netAppSG, "vpc-endpoint": netEndpointA}[kind]
}

func Test_parseEC2_duplicateKeys(t *testing.T) {
	t.Parallel()

	const vpc = `{"VpcId":"` + netVPC + `"}`

	for name, body := range map[string]string{
		"Vpcs が、資源入りの配列と空の配列の2回": `{"Vpcs":[` + vpc + `],"Vpcs":[]}`,
		"Vpcs が、空の配列と資源入りの配列の2回": `{"Vpcs":[],"Vpcs":[` + vpc + `]}`,
		"要素の中の VpcId が2回":        `{"Vpcs":[{"VpcId":"` + netOtherVPC + `","VpcId":"` + netVPC + `"}]}`,
		"要素の中の Tags が2回":         `{"Vpcs":[{"VpcId":"` + netVPC + `","Tags":[{"Key":"tabp:run","Value":"x"}],"Tags":[]}]}`,
		"tag の中の Value が2回":      `{"Vpcs":[{"VpcId":"` + netVPC + `","Tags":[{"Key":"tabp:run","Value":"x","Value":"y"}]}]}`,
		"NextToken が2回（後ろが空）":    `{"Vpcs":[` + vpc + `],"NextToken":"x","NextToken":""}`,
	} {
		t.Run(name+"在る応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			got, err := parseEC2([]byte(body), netKind(t, "vpc"))
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Nil(t, got)
		})
	}

	t.Run("重なりの無い同じ形の応答は読める", func(t *testing.T) {
		t.Parallel()

		got, err := parseEC2([]byte(`{"Vpcs":[`+vpc+`]}`), netKind(t, "vpc"))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, netVPC, got[0].id)
	})
}

func Test_stringField(t *testing.T) {
	t.Parallel()

	e := map[string]json.RawMessage{"a": json.RawMessage(`"x"`), "empty": json.RawMessage(`""`), "null": json.RawMessage(`null`), "n": json.RawMessage(`1`)}

	got, ok := stringField(e, "a")
	assert.True(t, ok)
	assert.Equal(t, "x", got)

	for _, name := range []string{"empty", "null", "n", "missing"} {
		got, ok := stringField(e, name)
		assert.False(t, ok, name)
		assert.Empty(t, got, name)
	}
}

func Test_ec2Tags(t *testing.T) {
	t.Parallel()

	t.Run("key から値への map に読み、空の値を受ける", func(t *testing.T) {
		t.Parallel()

		got, ok := ec2Tags(json.RawMessage(`[{"Key":"a","Value":"x"},{"Key":"b","Value":""}]`))
		assert.True(t, ok)
		assert.Equal(t, map[string]string{"a": "x", "b": ""}, got)
	})

	t.Run("欄が無いか、空の配列なら、空の map", func(t *testing.T) {
		t.Parallel()

		for _, raw := range []string{"", "[]"} {
			got, ok := ec2Tags(json.RawMessage(raw))
			assert.True(t, ok, raw)
			assert.Equal(t, map[string]string{}, got, raw)
		}
	})

	for name, raw := range map[string]string{
		"null": `null`, "配列でない": `{"a":"x"}`, "Key が無い": `[{"Value":"x"}]`, "Value が無い": `[{"Key":"a"}]`,
		"Key が null": `[{"Key":null,"Value":"x"}]`, "同じ Key": `[{"Key":"a","Value":"x"},{"Key":"a","Value":"y"}]`,
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			got, ok := ec2Tags(json.RawMessage(raw))
			assert.False(t, ok)
			assert.Nil(t, got)
		})
	}
}

func Test_mainAssociation(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw      string
		main, ok bool
	}{
		"欄が無い":              {"", false, true},
		"空の配列":              {`[]`, false, true},
		"Main が false だけ":   {`[{"Main":false},{"Main":false}]`, false, true},
		"Main が true を1つ持つ": {`[{"Main":false},{"Main":true}]`, true, true},
		"null":              {`null`, false, false},
		"配列でない":             {`{"Main":true}`, false, false},
		"Main が無い要素":        {`[{"Main":true},{}]`, false, false},
		"Main が null":       {`[{"Main":null}]`, false, false},
		"Main が bool でない":   {`[{"Main":"true"}]`, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			main, ok := mainAssociation(json.RawMessage(c.raw))
			assert.Equal(t, c.main, main)
			assert.Equal(t, c.ok, ok)
		})
	}
}

func Test_listTagged(t *testing.T) {
	t.Parallel()

	for kind, lit := range ec2Literals {
		t.Run(kind+" の tag の列挙は、操作・filter・region を、それぞれ別の引数で渡す", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				"ec2 " + lit.op + " --filters Name=tag:tabp:usecase,Values=other-usecase --region " + otherRegion + " --output json": netList(t, kind),
			})

			_, err := listTagged(f.Run, netKind(t, kind), "other-usecase", otherRegion)
			require.NoError(t, err)
			assert.Equal(t, [][]string{
				{"ec2", lit.op, "--filters", "Name=tag:tabp:usecase,Values=other-usecase", "--region", otherRegion, "--output", "json"},
			}, f.CallArgs)
		})
	}

	for _, kind := range netKinds {
		t.Run(kind+" を、usecase の tag の filter と region を持つ引数列で、run を問わずに列挙する", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{tagKey(kind): netList(t, kind,
				netElement(kind, sampleID(kind), netRun, nil), netElement(kind, strings.Split(sampleID(kind), "-")[0]+"-"+netStray, netPast, nil))})

			got, err := listTagged(f.Run, netKind(t, kind), netUsecase, region)
			require.NoError(t, err)
			assert.Equal(t, []string{sampleID(kind), strings.Split(sampleID(kind), "-")[0] + "-" + netStray}, []string{got[0].id, got[1].id})
			assert.Equal(t, []string{tagKey(kind)}, f.Calls)
		})

		for name, result := range map[string]replicatest.Result{
			"list の欄の無い応答":               {Out: `{}`},
			"usecase の tag を持たない要素の在る応答": netList(t, kind, netElement(kind, sampleID(kind), "", nil)),
			"usecase の tag の値が違う要素の在る応答": netList(t, kind, netElement(kind, sampleID(kind), netRun, map[string]any{
				"Tags": []map[string]string{{"Key": "tabp:usecase", "Value": "state-backend"}, {"Key": "tabp:run", "Value": netRun}},
			})),
		} {
			t.Run(kind+" の、"+name+"は replica.ErrResponse", func(t *testing.T) {
				t.Parallel()

				got, err := listTagged(replicatest.NewFakeAWS(t, map[string]replicatest.Result{tagKey(kind): result}).Run, netKind(t, kind), netUsecase, region)
				require.ErrorIs(t, err, replica.ErrResponse)
				assert.Nil(t, got)
			})
		}

		t.Run(kind+" の列挙が拒まれれば、空と読まずに aws の失敗を返す", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{tagKey(kind): rejected("UnauthorizedOperation", "Describe")})

			got, err := listTagged(f.Run, netKind(t, kind), netUsecase, region)
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Nil(t, got)
		})
	}
}

func Test_listMembers(t *testing.T) {
	t.Parallel()

	t.Run("VPC の ID が1つも無ければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		for _, kind := range netKinds[1:] {
			for _, vpcs := range [][]string{nil, {}} {
				f := replicatest.NewFakeAWS(t, nil)

				got, err := listMembers(f.Run, netKind(t, kind), vpcs, region)
				require.NoError(t, err, kind)
				assert.Empty(t, got, kind)
				assert.Empty(t, f.Calls, kind)
			}
		}
	})

	for _, kind := range netKinds[1:] {
		other := strings.Split(sampleID(kind), "-")[0] + "-" + netStray

		t.Run(kind+" を、VPC ごとに、vpc-id の filter と region を持つ引数列で、tag を問わずに列挙する", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				memberKey(kind, netVPC):      netList(t, kind, netElement(kind, sampleID(kind), "", nil)),
				memberKey(kind, netOtherVPC): netList(t, kind, netElement(kind, other, netRun, map[string]any{"VpcId": netOtherVPC})),
			})

			got, err := listMembers(f.Run, netKind(t, kind), []string{netVPC, netOtherVPC}, region)
			require.NoError(t, err)
			assert.Equal(t, []string{sampleID(kind), other}, []string{got[0].id, got[1].id})
			assert.Equal(t, []string{memberKey(kind, netVPC), memberKey(kind, netOtherVPC)}, f.Calls)
		})

		t.Run(kind+" の応答の VpcId が、問い合わせた VPC と違えば replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				memberKey(kind, netVPC): netList(t, kind, netElement(kind, sampleID(kind), netRun, map[string]any{"VpcId": netOtherVPC})),
			})

			got, err := listMembers(f.Run, netKind(t, kind), []string{netVPC}, region)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Nil(t, got)
		})

		t.Run(kind+" の所属の入力が VPC の ID の形でなければ、aws を起動せず replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			for _, id := range []string{"", "*", sampleID(kind), netVPC + ",x"} {
				f := replicatest.NewFakeAWS(t, nil)

				_, err := listMembers(f.Run, netKind(t, kind), []string{id}, region)
				require.ErrorIs(t, err, replica.ErrResponse, id)
				assert.Empty(t, f.Calls, id)
			}
		})

		t.Run(kind+" の所属の列挙の、読めない応答は replica.ErrResponse、拒否は aws の失敗", func(t *testing.T) {
			t.Parallel()

			_, err := listMembers(replicatest.NewFakeAWS(t, map[string]replicatest.Result{memberKey(kind, netVPC): {Out: `{}`}}).Run, netKind(t, kind), []string{netVPC}, region)
			require.ErrorIs(t, err, replica.ErrResponse)

			_, err = listMembers(replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				memberKey(kind, netVPC): rejected("UnauthorizedOperation", "Describe"),
			}).Run, netKind(t, kind), []string{netVPC}, region)
			require.ErrorIs(t, err, replica.ErrAWS)
		})
	}

	for name, c := range map[string]struct {
		second replicatest.Result
		want   error
	}{
		"拒まれれば aws の失敗":                    {rejected("UnauthorizedOperation", "DescribeSubnets"), replica.ErrAWS},
		"list の欄が無ければ replica.ErrResponse": {replicatest.Result{Out: `{}`}, replica.ErrResponse},
	} {
		t.Run("1つ目の VPC に資源が在っても、2つ目の VPC の応答が"+name+"で、1つ目の分を返さない", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				memberKey("subnet", netVPC):      netList(t, "subnet", netElement("subnet", netSubnetA, netRun, nil)),
				memberKey("subnet", netOtherVPC): c.second,
			})

			got, err := listMembers(f.Run, netKind(t, "subnet"), []string{netVPC, netOtherVPC}, region)
			require.ErrorIs(t, err, c.want)
			assert.Nil(t, got)
			assert.Equal(t, []string{memberKey("subnet", netVPC), memberKey("subnet", netOtherVPC)}, f.Calls)
		})
	}

	for kind, lit := range ec2Literals {
		if kind == "vpc" {
			continue
		}

		t.Run(kind+" の所属の列挙は、操作・filter・region を、それぞれ別の引数で渡す", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
				"ec2 " + lit.op + " --filters Name=vpc-id,Values=vpc-0a000000000000001 --region " + otherRegion + " --output json": netList(t, kind),
			})

			_, err := listMembers(f.Run, netKind(t, kind), []string{"vpc-0a000000000000001"}, otherRegion)
			require.NoError(t, err)
			assert.Equal(t, [][]string{{"ec2", lit.op, "--filters", "Name=vpc-id,Values=vpc-0a000000000000001", "--region", otherRegion, "--output", "json"}}, f.CallArgs)
		})
	}

	t.Run("同じ VPC を2回渡して、同じ ID が2つの応答に在れば replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{memberKey("subnet", netVPC): netList(t, "subnet", netElement("subnet", netSubnetA, netRun, nil))})

		_, err := listMembers(f.Run, netKind(t, "subnet"), []string{netVPC, netVPC}, region)
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_readByID(t *testing.T) {
	t.Parallel()

	for kind, lit := range ec2Literals {
		args := []string{"ec2", lit.op, lit.flag, lit.id, "--region", otherRegion, "--output", "json"}

		for _, code := range lit.notFound {
			t.Run(kind+" は、"+lit.flag+" で名指し、"+lit.operation+" が "+code+" で拒まれれば、無い", func(t *testing.T) {
				t.Parallel()

				f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{strings.Join(args, " "): rejected(code, lit.operation)})

				_, found, err := readByID(f.Run, netKind(t, kind), lit.id, otherRegion)
				require.NoError(t, err)
				assert.False(t, found)
				assert.Equal(t, [][]string{args}, f.CallArgs)
			})
		}

		t.Run(kind+" が「無い」と読む code は、この表のものだけ", func(t *testing.T) {
			t.Parallel()

			assert.ElementsMatch(t, lit.notFound, ec2Calls[kind].notFound)
		})
	}

	t.Run("字面の表は、ID で見分ける種類の全部を持つ", func(t *testing.T) {
		t.Parallel()

		assert.ElementsMatch(t, netKinds, slices.Collect(maps.Keys(ec2Literals)))
		assert.Len(t, ec2Calls, len(ec2Literals))
	})

	for _, kind := range netKinds {
		id := sampleID(kind)
		k := netKind(t, kind)

		t.Run(kind+" を、ID を名指す引数と region を持つ引数列で読み、同じ ID の資源が返れば、在る", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): netList(t, kind, netElement(kind, id, netRun, nil))})

			got, found, err := readByID(f.Run, k, id, region)
			require.NoError(t, err)
			assert.True(t, found)
			assert.Equal(t, id, got.id)
			assert.Equal(t, []string{idKey(kind, id)}, f.Calls)
		})

		for _, code := range ec2Calls[kind].notFound {
			t.Run(kind+" の describe の操作が "+code+" で拒まれれば、無い", func(t *testing.T) {
				t.Parallel()

				result := rejected(code, ec2Calls[kind].operation)

				_, found, err := readByID(replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): result}).Run, k, id, region)
				require.NoError(t, err)
				assert.False(t, found)
			})

			another := "DescribeVpcs"
			if kind == "vpc" {
				another = "DescribeSubnets"
			}

			for _, operation := range []string{another, "Describe", strings.ToLower(ec2Calls[kind].operation), ec2Calls[kind].operation + "x"} {
				t.Run(kind+" の "+code+" でも、操作の名前が "+operation+" なら、無いと読まずに aws の失敗を返す", func(t *testing.T) {
					t.Parallel()

					result := rejected(code, operation)

					_, found, err := readByID(replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): result}).Run, k, id, region)
					require.ErrorIs(t, err, replica.ErrAWS)
					assert.False(t, found)
				})
			}
		}

		wrong := "InvalidVpcID.NotFound"
		if kind == "vpc" {
			wrong = "InvalidSubnetID.NotFound"
		}

		for _, code := range []string{"UnauthorizedOperation", "RequestLimitExceeded", wrong, "NotFound", strings.ToLower(ec2Calls[kind].notFound[0])} {
			t.Run(kind+" が "+code+" で拒まれれば、無いと読まずに aws の失敗を返す", func(t *testing.T) {
				t.Parallel()

				result := rejected(code, ec2Calls[kind].operation)

				_, found, err := readByID(replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): result}).Run, k, id, region)
				require.ErrorIs(t, err, replica.ErrAWS)
				assert.False(t, found)
			})
		}

		other := strings.Split(id, "-")[0] + "-" + netStray

		for name, result := range map[string]replicatest.Result{
			"成功して空の応答":      netList(t, kind),
			"成功して違う ID の応答": netList(t, kind, netElement(kind, other, netRun, nil)),
			"成功して2つの資源の応答":  netList(t, kind, netElement(kind, id, netRun, nil), netElement(kind, other, netRun, nil)),
			"list の欄の無い応答":  {Out: `{}`},
			"空の stdout":     {Out: ``},
		} {
			t.Run(kind+" の、"+name+"は、無いと読まずに replica.ErrResponse", func(t *testing.T) {
				t.Parallel()

				_, found, err := readByID(replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): result}).Run, k, id, region)
				require.ErrorIs(t, err, replica.ErrResponse)
				assert.False(t, found)
			})
		}

		t.Run(kind+" の aws を起動できなければ、その error を返す", func(t *testing.T) {
			t.Parallel()

			_, found, err := readByID(replicatest.NewFakeAWS(t, map[string]replicatest.Result{idKey(kind, id): {Err: os.ErrClosed}}).Run, k, id, region)
			require.ErrorIs(t, err, os.ErrClosed)
			assert.False(t, found)
		})
	}
}

func Test_listTopics(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, body string) ([]string, error) {
		t.Helper()

		return listTopics(replicatest.NewFakeAWS(t, map[string]replicatest.Result{topicsKey: {Out: body}}).Run, "itpa", region)
	}

	t.Run("TopicArn の最後の欄を名前に読み、接頭辞で始まるものだけを、region を持つ引数列で返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{topicsKey: topics(t, "tabp-sandbox-notify", netTopic, netPast+"-x", "x-"+netTopic)})

		got, err := listTopics(f.Run, "itpa", region)
		require.NoError(t, err)
		assert.Equal(t, []string{netTopic, netPast + "-x"}, got)
		assert.Equal(t, []string{topicsKey}, f.Calls)
	})

	t.Run("空の Topics は、空の成功", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Topics":[]}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	arn := func(s string) string { return `{"Topics":[{"TopicArn":"` + s + `"}]}` }

	for name, body := range map[string]string{
		"JSON でない":                `x`,
		"空の stdout":               ``,
		"Topics が無い":              `{}`,
		"Topics が null":           `{"Topics":null}`,
		"Topics が配列でない":           `{"Topics":"x"}`,
		"NextToken が空でない":         `{"Topics":[],"NextToken":"x"}`,
		"NextToken が在って null":     `{"Topics":[],"NextToken":null}`,
		"TopicArn が無い":            `{"Topics":[{}]}`,
		"TopicArn が null":         `{"Topics":[{"TopicArn":null}]}`,
		"TopicArn が5欄":            arn("arn:aws:sns:ap-northeast-1:" + netTopic),
		"TopicArn が7欄":            arn("arn:aws:sns:ap-northeast-1:111111111111:" + netTopic + ":x"),
		"TopicArn が名前だけ":          arn(netTopic),
		"service が sns でない":       arn("arn:aws:sqs:ap-northeast-1:111111111111:" + netTopic),
		"別の region":               arn("arn:aws:sns:us-east-1:111111111111:" + netTopic),
		"アカウントが11桁":               arn("arn:aws:sns:ap-northeast-1:11111111111:" + netTopic),
		"名前が空":                    arn("arn:aws:sns:ap-northeast-1:111111111111:"),
		"partition が空":            arn("arn::sns:ap-northeast-1:111111111111:" + netTopic),
		"arn で始まらない":              arn("urn:aws:sns:ap-northeast-1:111111111111:" + netTopic),
		"partition が表に無い":         arn("arn:aws-x:sns:ap-northeast-1:111111111111:" + netTopic),
		"partition が大文字":          arn("arn:AWS:sns:ap-northeast-1:111111111111:" + netTopic),
		"partition が aws で始まる別の語": arn("arn:awsx:sns:ap-northeast-1:111111111111:" + netTopic),
		"名前の頭に空白（接頭辞の外へ落ちる）":          arn("arn:aws:sns:ap-northeast-1:111111111111: " + netTopic),
		"名前の末尾に空白":                    arn("arn:aws:sns:ap-northeast-1:111111111111:" + netTopic + " "),
		"名前に . が在る":                   arn("arn:aws:sns:ap-northeast-1:111111111111:x." + netTopic),
		"名前に / が在る":                   arn("arn:aws:sns:ap-northeast-1:111111111111:x/" + netTopic),
		"接頭辞の外の名前に、文法の外の字":            arn("arn:aws:sns:ap-northeast-1:111111111111:tabp+notify"),
		"fifo の前が . でない字（itpa+fifo）":  arn("arn:aws:sns:ap-northeast-1:111111111111:itpa+fifo"),
		"名前が .fifo だけ":                arn("arn:aws:sns:ap-northeast-1:111111111111:.fifo"),
		"名前が .fifo を2つ持つ":             arn("arn:aws:sns:ap-northeast-1:111111111111:" + netTopic + ".fifo.fifo"),
		"名前が 257 文字":                  arn("arn:aws:sns:ap-northeast-1:111111111111:" + strings.Repeat("a", 257)),
		"FIFO の名前が、.fifo を含めて 257 文字": arn("arn:aws:sns:ap-northeast-1:111111111111:" + strings.Repeat("a", 252) + ".fifo"),
		"同じ TopicArn の重なり（接頭辞の内）": toJSON(t, map[string]any{"Topics": []map[string]string{
			{"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:" + netTopic}, {"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:" + netTopic},
		}}),
		"同じ TopicArn の重なり（接頭辞の外）": toJSON(t, map[string]any{"Topics": []map[string]string{
			{"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:tabp-notify"}, {"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:" + netTopic},
			{"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:tabp-notify"},
		}}),
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, body)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Nil(t, got)
		})
	}

	for _, partition := range []string{"aws", "aws-cn", "aws-us-gov"} {
		t.Run("partition が "+partition+" の TopicArn を読む", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, arn("arn:"+partition+":sns:ap-northeast-1:111111111111:"+netTopic))
			require.NoError(t, err)
			assert.Equal(t, []string{netTopic}, got)
		})
	}

	for name, topic := range map[string]string{
		"大文字・数字・- と _": "itpa-A_9",
		"256 文字":       "itpa" + strings.Repeat("a", 252),
		"FIFO":         "itpa-notify.fifo",
		"FIFO で、.fifo を含めて 256 文字": "itpa" + strings.Repeat("a", 247) + ".fifo",
	} {
		t.Run("名前が"+name+"の topic を読む", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, arn("arn:aws:sns:ap-northeast-1:111111111111:"+topic))
			require.NoError(t, err)
			assert.Equal(t, []string{topic}, got)
		})
	}

	for name, topic := range map[string]string{"FIFO の": "tabp-notify.fifo", "1 文字の": "i", ".fifo の前が 1 文字の": "a.fifo"} {
		t.Run("接頭辞の外の、"+name+" topic が在っても読める", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, arn("arn:aws:sns:ap-northeast-1:111111111111:"+topic))
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}

	t.Run("同じ名前でも、アカウントの違う TopicArn は重なりと読まない", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, toJSON(t, map[string]any{"Topics": []map[string]string{
			{"TopicArn": "arn:aws:sns:ap-northeast-1:111111111111:" + netTopic}, {"TopicArn": "arn:aws:sns:ap-northeast-1:222222222222:" + netTopic},
		}}))
		require.NoError(t, err)
		assert.Equal(t, []string{netTopic, netTopic}, got)
	})

	const topicARN = `{"TopicArn":"arn:aws:sns:ap-northeast-1:111111111111:` + netTopic + `"}`

	for name, body := range map[string]string{
		"Topics が、資源入りの配列と空の配列の2回": `{"Topics":[` + topicARN + `],"Topics":[]}`,
		"Topics が、空の配列と資源入りの配列の2回": `{"Topics":[],"Topics":[` + topicARN + `]}`,
		"要素の中の TopicArn が2回":       `{"Topics":[{"TopicArn":"arn:aws:sns:ap-northeast-1:111111111111:tabp-notify","TopicArn":"arn:aws:sns:ap-northeast-1:111111111111:` + netTopic + `"}]}`,
		"NextToken が2回（後ろが空）":      `{"Topics":[],"NextToken":"x","NextToken":""}`,
	} {
		t.Run(name+"在る応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, body)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Nil(t, got)
		})
	}

	t.Run("拒まれれば、空と読まずに aws の失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{topicsKey: rejected("AuthorizationError", "ListTopics")})

		_, err := listTopics(f.Run, "itpa", region)
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_memberVPCs(t *testing.T) {
	t.Parallel()

	tagged := []ec2Item{
		{id: netVPC, tags: map[string]string{"tabp:run": netRun}},
		{id: netOtherVPC, tags: map[string]string{"tabp:run": netPast}},
		{id: "vpc-" + netStray, tags: map[string]string{}},
	}

	t.Run("記録が在れば、tag の列挙に依らず、記録の VPC", func(t *testing.T) {
		t.Parallel()

		rec := netRecord()

		assert.Equal(t, []string{netVPC}, memberVPCs(&rec, netRun)(nil))
		assert.Equal(t, []string{netVPC}, memberVPCs(&rec, netRun)(tagged[1:]))
	})

	t.Run("記録が無ければ、run の tag がこの run の VPC", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{netVPC}, memberVPCs(nil, netRun)(tagged))
		assert.Empty(t, memberVPCs(nil, netRun)(tagged[1:]))
		assert.Empty(t, memberVPCs(nil, netRun)(nil))
	})

	t.Run("記録も run も無ければ、tag の列挙の VPC の全部", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{netVPC, netOtherVPC, "vpc-" + netStray}, memberVPCs(nil, "")(tagged))
	})
}

func Test_counted(t *testing.T) {
	t.Parallel()

	members := []ec2Item{{id: netRoutes}, {id: netMainRoute, implicit: true}, {id: "rtb-" + netStray}}

	t.Run("VPC が一緒に作るもののうち、記録に無いものだけを除く", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{netRoutes, "rtb-" + netStray}, sortedIDs(counted(members, []string{netRoutes})))
		assert.Equal(t, []string{netRoutes, "rtb-" + netStray}, sortedIDs(counted(members, nil)))
	})

	t.Run("記録に在るものは、VPC が一緒に作る印が在っても数える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{netRoutes, netMainRoute, "rtb-" + netStray}, sortedIDs(counted(members, []string{netMainRoute})))
	})

	assert.Empty(t, counted(nil, []string{netRoutes}))
}

func Test_sortedIDs(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{netSubnetA, netSubnetC}, sortedIDs(items(netSubnetC, netSubnetA)))
	assert.Empty(t, sortedIDs(nil))
	assert.NotNil(t, sortedIDs(nil), "空の集合どうしを slices.Equal で比べられる")
}

func Test_ofRun(t *testing.T) {
	t.Parallel()

	list := append(items(netSubnetA), ec2Item{id: netSubnetC, tags: map[string]string{"tabp:run": netPast}}, ec2Item{id: "subnet-" + netStray, tags: map[string]string{}})

	assert.Equal(t, []string{netSubnetA}, sortedIDs(ofRun(list, netRun)))
	assert.Equal(t, []string{netSubnetC}, sortedIDs(ofRun(list, netPast)))
	assert.Empty(t, ofRun(list, netRun+"0"), "run の値が接頭辞になる別の run を数えない")
	assert.Empty(t, ofRun(nil, netRun))
}

func Test_distinct(t *testing.T) {
	t.Parallel()

	got := distinct(items(netSubnetA, netSubnetC), items(netSubnetC, "subnet-"+netStray), nil)

	assert.Equal(t, []string{netSubnetA, netSubnetC, "subnet-" + netStray}, []string{got[0].id, got[1].id, got[2].id})
	assert.Len(t, got, 3)
	assert.Empty(t, distinct())
}

func Test_inventory_found(t *testing.T) {
	t.Parallel()

	inv := appliedInventory()

	assert.Equal(t, []string{netAppSG, netEndSG, netDefaultSG}, sortedIDs(inv.found("security-group")), "2つの経路に出た同じ ID は1回だけ。VPC が一緒に作るものも除かない")
	assert.Equal(t, []string{netVPC}, sortedIDs(inv.found("vpc")))
	assert.Empty(t, inv.found("sns-topic"))
	assert.Empty(t, inventory{}.found("vpc"))
}

func Test_checkPresentIDs(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, edit func(inv *inventory, rec *replica.Record)) (string, map[string][]string, error) {
		t.Helper()

		inv, rec := appliedInventory(), netRecord()
		if edit != nil {
			edit(&inv, &rec)
		}

		var (
			out      bytes.Buffer
			observed map[string][]string
		)

		r := replica.NewReport(&out)
		observed = checkPresentIDs(r, networkDecl(t), rec, inv, netRun)
		assertNetPublic(t, out.String())

		return out.String(), observed, r.Result()
	}

	t.Run("tag の列挙と所属の列挙が記録と同じ集合なら通し、VPC が一緒に作る main の Route Table と default の Security Group を数えない", func(t *testing.T) {
		t.Parallel()

		out, observed, err := check(t, nil)
		require.NoError(t, err)
		assert.Equal(t, 8, strings.Count(out, "✅"), out)
		assert.Contains(t, out, "✅ この run の tag を持つ資源の ID の集合が、記録の ID の集合と同じ\n診断: kind=residue; resource=vpc; count=1\n")
		assert.Contains(t, out, "✅ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と同じ（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=security-group; count=2\n")
		assert.Contains(t, out, "どれも available\n診断: kind=residue; resource=vpc-endpoint; count=2\n")
		assert.Equal(t, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}, observed)
	})

	t.Run("記録の ID が辞書順でなくても（id_outputs の順のまま）、列挙と同じ集合なら通す", func(t *testing.T) {
		t.Parallel()

		out, observed, err := check(t, func(_ *inventory, rec *replica.Record) {
			rec.Resources["subnet"] = []string{netSubnetC, netSubnetA}
			rec.Resources["security-group"] = []string{netEndSG, netAppSG}
		})
		require.NoError(t, err)
		assert.Equal(t, 8, strings.Count(out, "✅"), out)
		assert.Equal(t, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}, observed)
	})

	t.Run("列挙の順が ID の辞書順でなくても、記録と同じ集合なら通す", func(t *testing.T) {
		t.Parallel()

		_, observed, err := check(t, func(inv *inventory, _ *replica.Record) {
			for _, kind := range []string{"subnet", "security-group", "vpc-endpoint"} {
				slices.Reverse(inv.tagged[kind])
			}
		})
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}, observed)
	})

	t.Run("過去の run の tag の資源は、この run の集合に入れない", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, func(inv *inventory, _ *replica.Record) {
			inv.tagged["subnet"] = append(inv.tagged["subnet"], ec2Item{id: "subnet-" + netStray, vpc: netOtherVPC, tags: map[string]string{"tabp:run": netPast}})
		})
		require.NoError(t, err)
	})

	stray := func(kind string) ec2Item {
		return items(strings.Split(sampleID(kind), "-")[0] + "-" + netStray)[0]
	}

	for name, c := range map[string]struct {
		edit func(inv *inventory, rec *replica.Record)
		want string
	}{
		"tag の列挙が記録より1つ多い": {func(inv *inventory, _ *replica.Record) { inv.tagged["vpc"] = append(inv.tagged["vpc"], stray("vpc")) },
			"❌ この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う\n診断: kind=residue; resource=vpc; count=2\n"},
		"tag の列挙が記録より1つ少ない": {func(inv *inventory, _ *replica.Record) { inv.tagged["subnet"] = inv.tagged["subnet"][:1] },
			"❌ この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う\n診断: kind=residue; resource=subnet; count=1\n"},
		"tag の列挙が記録と同数で、別の集合": {func(inv *inventory, _ *replica.Record) { inv.tagged["subnet"][1] = stray("subnet") },
			"❌ この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う\n診断: kind=residue; resource=subnet; count=2\n"},
		"tag の列挙が空": {func(inv *inventory, _ *replica.Record) { inv.tagged["route-table"] = nil },
			"❌ この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う\n診断: kind=residue; resource=route-table; count=0\n"},
		"所属の列挙に、tag を持たない余剰が在る": {func(inv *inventory, _ *replica.Record) {
			inv.members["subnet"] = append(inv.members["subnet"], ec2Item{id: "subnet-" + netStray, vpc: netVPC, tags: map[string]string{}})
		}, "❌ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）\n診断: kind=residue; resource=subnet; count=3\n"},
		"所属の列挙が記録より1つ少ない": {func(inv *inventory, _ *replica.Record) {
			inv.members["security-group"] = inv.members["security-group"][1:]
		},
			"❌ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）\n診断: kind=residue; resource=security-group; count=1\n"},
		"所属の列挙が空（VPC の ID が無く、起動しなかった）": {func(inv *inventory, _ *replica.Record) { inv.members = map[string][]ec2Item{} },
			"❌ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）\n診断: kind=residue; resource=subnet; count=0\n"},
		"default でない名前の、tag を持たない Security Group が所属に在る": {func(inv *inventory, _ *replica.Record) {
			inv.members["security-group"][2].implicit = false
		}, "❌ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）\n診断: kind=residue; resource=security-group; count=3\n"},
		"記録に在る main の Route Table が、所属の列挙に無い": {func(inv *inventory, rec *replica.Record) {
			rec.Resources["route-table"][0] = netMainRoute
			inv.tagged["route-table"] = items(netMainRoute)
			inv.members["route-table"] = inv.members["route-table"][:1]
		}, "❌ 記録の VPC に属する資源の ID の集合が、記録の ID の集合と違う（tag を持たない余剰か、欠け）\n診断: kind=residue; resource=route-table; count=1\n"},
		"tag の列挙に、この run の tag を持つ default の Security Group が在る（tag の列挙は除かない）": {func(inv *inventory, _ *replica.Record) {
			group := items(netDefaultSG)[0]
			group.implicit = true
			inv.tagged["security-group"] = append(inv.tagged["security-group"], group)
			inv.members["security-group"][2] = group
		}, "❌ この run の tag を持つ資源の ID の集合が、記録の ID の集合と違う\n診断: kind=residue; resource=security-group; count=3\n"},
		"endpoint の所属と tag が同数で、別の集合": {func(inv *inventory, _ *replica.Record) { inv.members["vpc-endpoint"][1] = stray("vpc-endpoint") },
			"❌ 記録の VPC に属する資源の ID の集合が、この run の tag を持つ資源の ID の集合と違う\n診断: kind=residue; resource=vpc-endpoint; count=2\n"},
		"endpoint の所属が tag より1つ多い": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"] = append(inv.members["vpc-endpoint"], stray("vpc-endpoint"))
		}, "❌ 記録の VPC に属する資源の ID の集合が、この run の tag を持つ資源の ID の集合と違う\n診断: kind=residue; resource=vpc-endpoint; count=3\n"},
		"endpoint の所属が tag より1つ少ない": {func(inv *inventory, _ *replica.Record) { inv.members["vpc-endpoint"] = inv.members["vpc-endpoint"][:1] },
			"❌ 記録の VPC に属する資源の ID の集合が、この run の tag を持つ資源の ID の集合と違う\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の所属と tag が、どちらも空": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"], inv.tagged["vpc-endpoint"] = nil, nil
		},
			"❌ 記録の VPC に属する資源の数が宣言と違う\n診断: kind=residue; resource=vpc-endpoint; count=0\n"},
		"endpoint が、同じ集合で、宣言の count より1つ多い": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"] = append(inv.members["vpc-endpoint"], stray("vpc-endpoint"))
			inv.tagged["vpc-endpoint"] = append(inv.tagged["vpc-endpoint"], stray("vpc-endpoint"))
		}, "❌ 記録の VPC に属する資源の数が宣言と違う\n診断: kind=residue; resource=vpc-endpoint; count=3\n"},
		"endpoint が、同じ集合で、宣言の count より1つ少ない": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"], inv.tagged["vpc-endpoint"] = inv.members["vpc-endpoint"][:1], inv.tagged["vpc-endpoint"][:1]
		}, "❌ 記録の VPC に属する資源の数が宣言と違う\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の1つが failed": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"][0].state, inv.tagged["vpc-endpoint"][0].state = "failed", "failed"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の1つが deleting": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"][1].state, inv.tagged["vpc-endpoint"][1].state = "deleting", "deleting"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の1つが、所属の列挙では available で、tag の列挙では pending": {func(inv *inventory, _ *replica.Record) {
			inv.tagged["vpc-endpoint"][1].state = "pending"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の1つが、tag の列挙では available で、所属の列挙では pending": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"][0].state = "pending"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"endpoint の2つが、片方ずつの列挙で available でない": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"][0].state, inv.tagged["vpc-endpoint"][1].state = "failed", "deleting"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=2\n"},
		"endpoint の1つが pending": {func(inv *inventory, _ *replica.Record) {
			inv.members["vpc-endpoint"][1].state, inv.tagged["vpc-endpoint"][1].state = "pending", "pending"
		}, "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			out, observed, err := check(t, c.edit)
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, c.want)

			if strings.Contains(c.want, "vpc-endpoint") {
				assert.Empty(t, observed, "通らなかった種類の ID を、見た ID の一覧に入れない")
			}
		})
	}

	t.Run("記録に在る main の Route Table は、所属の列挙で数える", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, func(inv *inventory, rec *replica.Record) {
			rec.Resources["route-table"][0] = netMainRoute
			inv.tagged["route-table"] = items(netMainRoute)
			inv.members["route-table"] = inv.members["route-table"][1:]
		})
		require.NoError(t, err)
	})
}

func Test_noteUnrecorded(t *testing.T) {
	t.Parallel()

	inv := appliedInventory()
	inv.tagged["subnet"] = append(inv.tagged["subnet"], ec2Item{id: "subnet-" + netStray, tags: map[string]string{"tabp:run": netPast}})

	var out bytes.Buffer

	r := replica.NewReport(&out)
	noteUnrecorded(r, networkDecl(t), inv, netRun)

	require.NoError(t, r.Result())
	assert.Zero(t, r.Checks(), "判定の行を出さない")
	assert.Equal(t, 5, strings.Count(out.String(), "⚠️ apply の記録が無いので、この run の tag を持つ資源を、記録の ID と比べられない\n"))
	assert.Contains(t, out.String(), "診断: kind=residue; resource=subnet; count=2\n")
	assert.Contains(t, out.String(), "診断: kind=residue; resource=vpc-endpoint; count=2\n")
	assertNetPublic(t, out.String())
}

func Test_checkResidueIDs(t *testing.T) {
	t.Parallel()

	type input struct {
		inv     inventory
		rec     *replica.Record
		named   map[string][]ec2Item
		unnamed []string
		proven  bool
	}

	check := func(t *testing.T, edit func(in *input)) (string, []string, error) {
		t.Helper()

		rec := netRecord()
		in := input{inv: destroyedInventory(), rec: &rec, named: map[string][]ec2Item{}, proven: true}

		if edit != nil {
			edit(&in)
		}

		var (
			out      bytes.Buffer
			unproven []string
		)

		r := replica.NewReport(&out)
		unproven = checkResidueIDs(r, networkDecl(t), in.rec, in.inv, in.named, in.unnamed, netRun, in.proven)
		assertNetPublic(t, out.String())

		return out.String(), unproven, r.Result()
	}

	tagged := func(id, run string) ec2Item {
		tags := map[string]string{"tabp:usecase": netUsecase}
		if run != "" {
			tags["tabp:run"] = run
		}

		return ec2Item{id: id, vpc: netVPC, tags: tags, state: "available"}
	}

	t.Run("どの経路にも残っていず、正の対照が通っていれば、種類ごとに「残っていない」と数える", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, nil)
		require.NoError(t, err)
		assert.Empty(t, unproven)
		assert.Equal(t, 5, strings.Count(out, "✅ 名指しの読み取り・run の tag・VPC の所属のどれにも残っていない\n"))
		assert.NotContains(t, out, "⚠️")
	})

	t.Run("ID で見分ける種類を宣言しない usecase は、何も出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.Empty(t, checkResidueIDs(replica.NewReport(&out), testDecl(t), nil, inventory{}, nil, nil, thisRun, false))
		assert.Empty(t, out.String())
	})

	for name, c := range map[string]struct {
		edit func(in *input)
		want string
	}{
		"記録の ID の名指しが成功する": {func(in *input) { in.named["vpc"] = items(netVPC) },
			"❌ 余剰: ID を名指した資源（記録の ID か、正の対照が見た ID）が destroy の後に残っている\n診断: kind=residue; resource=vpc; count=1\n"},
		"tag の列挙に、この run の値が残る": {func(in *input) { in.inv.tagged["subnet"] = []ec2Item{tagged(netSubnetA, netRun)} },
			"❌ 余剰: この run の tag を持つ資源が destroy の後に残っている\n診断: kind=residue; resource=subnet; count=1\n"},
		"所属の列挙に、tag を持たない資源が残る": {func(in *input) {
			in.inv.members["security-group"] = []ec2Item{{id: "sg-" + netStray, vpc: netVPC, tags: map[string]string{}}}
		}, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=security-group; count=1\n"},
		"所属の列挙に、記録に在る main の Route Table が残る": {func(in *input) {
			in.rec.Resources["route-table"][0] = netMainRoute
			in.inv.members["route-table"] = []ec2Item{{id: netMainRoute, vpc: netVPC, tags: map[string]string{}, implicit: true}}
		}, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=route-table; count=1\n"},
		"過去の run の値の tag の資源が在る": {func(in *input) { in.inv.tagged["vpc"] = []ec2Item{tagged(netOtherVPC, netPast)} },
			"❌ 余剰: 過去の run の tag を持つ資源が残っている\n診断: kind=residue; resource=vpc; count=1\n"},
		"run の tag が形の外の資源が在る": {func(in *input) { in.inv.tagged["route-table"] = []ec2Item{tagged("rtb-"+netStray, "hand-made")} },
			"❌ 余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない資源\n診断: kind=residue; resource=route-table; count=1\n"},
		"run の tag を持たない資源が在る": {func(in *input) { in.inv.tagged["vpc-endpoint"] = []ec2Item{tagged("vpce-"+netStray, "")} },
			"❌ 余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない資源\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"別の usecase の接頭辞の run の tag の資源が在る": {func(in *input) { in.inv.tagged["subnet"] = []ec2Item{tagged("subnet-"+netStray, thisRun)} },
			"❌ 余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない資源\n診断: kind=residue; resource=subnet; count=1\n"},
		"正の対照が見た endpoint の名指しが成功する": {func(in *input) { in.named["vpc-endpoint"] = items(netEndpointA) },
			"❌ 余剰: ID を名指した資源（記録の ID か、正の対照が見た ID）が destroy の後に残っている\n診断: kind=residue; resource=vpc-endpoint; count=1\n" +
				"⚠️ 残っている資源のうち、状態が deleted か deleting のもの（残存に数えている）\n診断: kind=residue; resource=vpc-endpoint; count=0\n"},
		"deleted の endpoint が名指しで返る": {func(in *input) {
			gone := items(netEndpointA, netEndpointB)
			gone[0].state = "deleted"
			in.named["vpc-endpoint"] = gone
		}, "❌ 余剰: ID を名指した資源（記録の ID か、正の対照が見た ID）が destroy の後に残っている\n診断: kind=residue; resource=vpc-endpoint; count=2\n" +
			"⚠️ 残っている資源のうち、状態が deleted か deleting のもの（残存に数えている）\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"deleting の endpoint が、名指しと所属の両方に在る": {func(in *input) {
			gone := items(netEndpointA)
			gone[0].state = "deleting"
			in.named["vpc-endpoint"], in.inv.members["vpc-endpoint"] = gone, gone
		}, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=vpc-endpoint; count=1\n" +
			"⚠️ 残っている資源のうち、状態が deleted か deleting のもの（残存に数えている）\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
	} {
		t.Run(name+"なら NG で、その種類を「残っていない」と数えない", func(t *testing.T) {
			t.Parallel()

			out, unproven, err := check(t, c.edit)
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, c.want)
			assert.Empty(t, unproven)
			assert.Equal(t, 4, strings.Count(out, "✅"), out)
		})
	}

	t.Run("VPC が残っていて、所属の列挙に main の Route Table と default の Security Group だけが在るなら、その2種類は数えず、VPC が余剰", func(t *testing.T) {
		t.Parallel()

		out, _, err := check(t, func(in *input) {
			in.named["vpc"] = items(netVPC)
			in.inv.members["route-table"] = []ec2Item{{id: netMainRoute, vpc: netVPC, tags: map[string]string{}, implicit: true}}
			in.inv.members["security-group"] = []ec2Item{{id: netDefaultSG, vpc: netVPC, tags: map[string]string{}, implicit: true}}
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, 1, strings.Count(out, "❌"), out)
		assert.Contains(t, out, "resource=vpc; count=1\n")
		assert.Contains(t, out, "✅ 名指しの読み取り・run の tag・VPC の所属のどれにも残っていない\n診断: kind=residue; resource=security-group; count=0\n")
	})

	t.Run("正の対照が通っていなければ、どの種類の空も数えず、種類を返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) { in.proven = false })
		require.NoError(t, err)
		assert.Equal(t, netKinds, unproven)
		assert.Equal(t, 5, strings.Count(out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n"))
		assert.NotContains(t, out, "✅")
	})

	t.Run("正の対照が通っていなくても、残っている資源は余剰にし、その種類は返さない", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) {
			in.proven = false
			in.inv.tagged["subnet"] = []ec2Item{tagged(netSubnetA, netRun)}
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, []string{"vpc", "route-table", "security-group", "vpc-endpoint"}, unproven)
		assert.NotContains(t, out, "✅")
	})

	t.Run("名指せなかった種類（正の対照が見た ID の一覧が無い）は、空を数えず、その種類だけを返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) { in.unnamed = []string{"vpc-endpoint"} })
		require.NoError(t, err)
		assert.Equal(t, []string{"vpc-endpoint"}, unproven)
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=vpc-endpoint; count=0\n")
		assert.Equal(t, 4, strings.Count(out, "✅"))
	})

	for _, run := range []string{"itpa12!", "itpa1a2b3c-x", "itpa", "itpa1A2b3c", "itpa1a2b3c4d5e6f7g"} {
		t.Run("宣言の接頭辞で始まり、後ろが形の外の run の tag（"+run+"）は、過去の run でなく、形の外に数える", func(t *testing.T) {
			t.Parallel()

			require.False(t, networkDecl(t).RunPattern().MatchString(run))

			out, _, err := check(t, func(in *input) { in.inv.tagged["subnet"] = []ec2Item{tagged("subnet-"+netStray, run)} })
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, "❌ 余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない資源\n診断: kind=residue; resource=subnet; count=1\n")
			assert.NotContains(t, out, "過去の run")
			assert.Equal(t, 1, strings.Count(out, "❌"), out)
		})
	}

	t.Run("名指せなかった種類は、余剰が見えていても、余剰の行を出したうえで、その種類を返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) {
			in.unnamed = []string{"vpc-endpoint"}
			in.inv.members["vpc-endpoint"] = []ec2Item{{id: "vpce-" + netStray, vpc: netVPC, tags: map[string]string{}, state: "available"}}
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, []string{"vpc-endpoint"}, unproven)
		assert.Contains(t, out, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=vpc-endpoint; count=1\n")
		assert.Contains(t, out, "⚠️ 正の対照が見た ID の一覧が無いので、ID を名指して読んでいない（見えた余剰のほかを判定できない）\n診断: kind=residue; resource=vpc-endpoint\n")
		assert.Equal(t, 4, strings.Count(out, "✅"))
	})

	t.Run("名指せた種類は、余剰が見えていれば、その種類を返さない", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) {
			in.inv.members["vpc-endpoint"] = []ec2Item{{id: "vpce-" + netStray, vpc: netVPC, tags: map[string]string{}, state: "available"}}
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Empty(t, unproven)
		assert.NotContains(t, out, "名指して読んでいない")
	})

	t.Run("記録が無ければ、どの種類の空も数えず、tag の列挙で見つけたこの run のものと所属を余剰の行にする", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, func(in *input) {
			in.rec, in.proven = nil, false
			in.inv.tagged["vpc"] = []ec2Item{tagged(netVPC, netRun)}
			in.inv.members["route-table"] = []ec2Item{
				{id: netMainRoute, vpc: netVPC, tags: map[string]string{}, implicit: true}, {id: netRoutes, vpc: netVPC, tags: map[string]string{}},
			}
		})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, []string{"subnet", "security-group", "vpc-endpoint"}, unproven)
		assert.Contains(t, out, "❌ 余剰: この run の tag を持つ資源が destroy の後に残っている\n診断: kind=residue; resource=vpc; count=1\n")
		assert.Contains(t, out, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=route-table; count=1\n")
		assert.Equal(t, 3, strings.Count(out, "⚠️ apply の記録が無いので、空の列挙を「残っていない」と数えない\n"))
		assert.NotContains(t, out, "✅")
	})
}

func Test_job_writeObserved(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, h *harness, seen map[string][]string) error {
		t.Helper()

		o := awsOpts("present")
		o.run = netRun

		return (&job{o: o, decl: networkDecl(t), d: h.d}).writeObserved(seen)
	}

	t.Run("見た ID の一覧を、run の値と一緒に、所有者だけが読み書きできる file へ書く", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)

		require.NoError(t, write(t, h, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}))
		assert.JSONEq(t, string(observedJSON(t, netEndpointA, netEndpointB)), string(h.fs.Files[observedPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[observedPath])
		assert.Equal(t, "observed.json", replica.ObservedFile)
	})

	t.Run("見た種類が無ければ、書かない", func(t *testing.T) {
		t.Parallel()

		for _, seen := range []map[string][]string{nil, {}} {
			h := netHarness(t, nil)

			require.NoError(t, write(t, h, seen))
			assert.NotContains(t, h.fs.Files, observedPath)
		}
	})

	t.Run("同じ path に在るものを先に消してから、新しく書く", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)
		h.fs.Files[observedPath], h.fs.Perms[observedPath] = []byte("old"), 0o644

		var ops []string

		h.d.remove = func(path string) error {
			ops = append(ops, "remove "+path)

			return h.fs.Remove(path)
		}
		h.d.writeFile = func(path string, data []byte, perm os.FileMode) error {
			_, exists := h.fs.Files[path]
			assert.False(t, exists, "書く時点で、前の file が残っている")

			ops = append(ops, "write "+path)

			return h.fs.WriteFile(path, data, perm)
		}

		require.NoError(t, write(t, h, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}))
		assert.Equal(t, []string{"remove " + observedPath, "write " + observedPath}, ops)
		assert.JSONEq(t, string(observedJSON(t, netEndpointA, netEndpointB)), string(h.fs.Files[observedPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[observedPath])
	})

	t.Run("前の file を消せなければ、書かずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)
		h.fs.Files[observedPath], h.fs.Perms[observedPath] = []byte("old"), 0o644
		h.fs.FailRemove = true
		h.d.writeFile = func(string, []byte, os.FileMode) error {
			t.Error("消せなかった path へ書いている")

			return nil
		}

		require.ErrorIs(t, write(t, h, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}), replica.ErrPrecondition)
		assert.Equal(t, "old", string(h.fs.Files[observedPath]))
		assert.Equal(t, os.FileMode(0o644), h.fs.Perms[observedPath])
	})

	t.Run("見た種類が無ければ、前の file も消さない", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)
		h.fs.Files[observedPath] = []byte("old")

		require.NoError(t, write(t, h, nil))
		assert.Equal(t, "old", string(h.fs.Files[observedPath]))
	})

	t.Run("書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)
		h.fs.FailWrite[observedPath] = true

		require.ErrorIs(t, write(t, h, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}), replica.ErrPrecondition)
		assert.NotContains(t, h.fs.Files, observedPath)
	})
}

func Test_job_readObserved(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, edit func(h *harness)) (map[string][]string, bool, error) {
		t.Helper()

		h := netHarness(t, nil)
		edit(h)

		o := awsOpts("residue")
		o.run = netRun

		return (&job{o: o, decl: networkDecl(t), d: h.d}).readObserved()
	}

	t.Run("正の対照が書いた一覧を読む", func(t *testing.T) {
		t.Parallel()

		got, found, err := read(t, func(h *harness) { h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB) })
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}, got)
	})

	t.Run("一覧が無ければ false で、error にしない", func(t *testing.T) {
		t.Parallel()

		got, found, err := read(t, func(*harness) {})
		require.NoError(t, err)
		assert.False(t, found)
		assert.Nil(t, got)
	})

	for name, raw := range map[string]string{
		"JSON でない":         `x`,
		"空":                ``,
		"別の run の project": `{"project":"` + netPast + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `"]}}`,
		"知らない欄":            `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `"]},"x":1}`,
		"2つ目の値":            `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `"]}}{}`,
		"ID が宣言の count より1つ少ない": `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `"]}}`,
		"ID が宣言の count より1つ多い":  `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `","vpce-` + netStray + `"]}}`,
		"ID の重なり":               `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointA + `"]}}`,
		"ID が種類の形の外":            `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netVPC + `"]}}`,
		"種類が無い":                 `{"project":"` + netRun + `","resources":{}}`,
		"resources が無い":         `{"project":"` + netRun + `"}`,
		"宣言に無い種類が在る":            `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `"],"vpc":[]}}`,
		"種類が別の名前":               `{"project":"` + netRun + `","resources":{"vpc":["` + netEndpointA + `","` + netEndpointB + `"]}}`,
	} {
		t.Run(name+"一覧は replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			got, found, err := read(t, func(h *harness) { h.fs.Files[observedPath] = []byte(raw) })
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.False(t, found)
			assert.Nil(t, got)
		})
	}

	endpointC := "vpce-" + netStray

	for name, raw := range map[string]string{
		"隣り合わない ID の重なり（数は宣言の count と同じ）": `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `","` + netEndpointA + `"]}}`,
		"隣り合う ID の重なり（数は宣言の count と同じ）":   `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointB + `","` + netEndpointA + `","` + netEndpointA + `"]}}`,
		"resources の中の、同じ種類の key の重なり": `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointB + `","x"],"vpc-endpoint":["` +
			netEndpointA + `","` + netEndpointB + `","` + endpointC + `"]}}`,
		"最上位の resources の重なり": `{"project":"` + netRun + `","resources":{"vpc-endpoint":[]},"resources":{"vpc-endpoint":["` +
			netEndpointA + `","` + netEndpointB + `","` + endpointC + `"]}}`,
		"最上位の project の重なり": `{"project":"` + netPast + `","project":"` + netRun + `","resources":{"vpc-endpoint":["` +
			netEndpointA + `","` + netEndpointB + `","` + endpointC + `"]}}`,
	} {
		t.Run("宣言の count が 3 のとき、"+name+"の在る一覧は replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := netHarness(t, nil)
			h.fs.Files[observedPath] = []byte(raw)

			d, err := readDeclaration(func(string) ([]byte, error) {
				return []byte(strings.Replace(networkJSON, `"count":2`, `"count":3`, 1)), nil
			}, "decl.json")
			require.NoError(t, err)

			o := awsOpts("residue")
			o.run = netRun

			got, found, err := (&job{o: o, decl: d, d: h.d}).readObserved()
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.False(t, found)
			assert.Nil(t, got)

			h.fs.Files[observedPath] = []byte(`{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + endpointC + `","` + netEndpointB + `","` + netEndpointA + `"]}}`)

			got, found, err = (&job{o: o, decl: d, d: h.d}).readObserved()
			require.NoError(t, err, "重なりの無い、同じ数の一覧は読める")
			assert.True(t, found)
			assert.Len(t, got["vpc-endpoint"], 3)
		})
	}

	t.Run("読めない file は、無いと読まずに replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		_, found, err := read(t, func(h *harness) {
			h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB)
			h.fs.FailRead[observedPath] = true
		})
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.False(t, found)
	})
}

func Test_job_readNamed(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, responses map[string]replicatest.Result, observed map[string][]string) (map[string][]ec2Item, []string, []string, error) {
		t.Helper()

		h := netHarness(t, responses)
		o := awsOpts("residue")
		o.run = netRun

		named, unnamed, err := (&job{o: o, decl: networkDecl(t), d: h.d}).readNamed(netRecord(), observed)

		return named, unnamed, h.aws.Calls, err
	}

	observed := map[string][]string{"vpc-endpoint": {netEndpointA, netEndpointB}}

	t.Run("記録の ID と、正の対照が見た ID を、1つずつ名指し、どれも無ければ空", func(t *testing.T) {
		t.Parallel()

		named, unnamed, calls, err := read(t, netDestroyed(t), observed)
		require.NoError(t, err)
		assert.Empty(t, named)
		assert.Empty(t, unnamed)
		assert.Equal(t, []string{
			idKey("vpc", netVPC), idKey("subnet", netSubnetA), idKey("subnet", netSubnetC), idKey("route-table", netRoutes),
			idKey("security-group", netAppSG), idKey("security-group", netEndSG), idKey("vpc-endpoint", netEndpointA), idKey("vpc-endpoint", netEndpointB),
		}, calls)
	})

	t.Run("残っていた資源を、種類ごとに返す", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[idKey("subnet", netSubnetC)] = netList(t, "subnet", netElement("subnet", netSubnetC, netRun, nil))
		r[idKey("vpc-endpoint", netEndpointA)] = netList(t, "vpc-endpoint", netElement("vpc-endpoint", netEndpointA, netRun, map[string]any{"State": "deleted"}))

		named, _, _, err := read(t, r, observed)
		require.NoError(t, err)
		assert.Equal(t, []string{netSubnetC}, sortedIDs(named["subnet"]))
		assert.Equal(t, "deleted", named["vpc-endpoint"][0].state)
		assert.Len(t, named, 2)
	})

	t.Run("正の対照が見た ID の一覧が無ければ、endpoint を名指さず、その種類を返す", func(t *testing.T) {
		t.Parallel()

		named, unnamed, calls, err := read(t, netDestroyed(t), nil)
		require.NoError(t, err)
		assert.Empty(t, named)
		assert.Equal(t, []string{"vpc-endpoint"}, unnamed)
		assert.Len(t, calls, 6)
		assert.NotContains(t, strings.Join(calls, "\n"), "describe-vpc-endpoints")
	})

	t.Run("名指しの読み取りの、NotFound でない拒否と読めない応答は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[idKey("route-table", netRoutes)] = rejected("UnauthorizedOperation", "DescribeRouteTables")

		_, _, _, err := read(t, r, observed)
		require.ErrorIs(t, err, replica.ErrAWS)

		r = netDestroyed(t)
		r[idKey("vpc-endpoint", netEndpointB)] = netList(t, "vpc-endpoint")

		_, _, _, err = read(t, r, observed)
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_enumerate_idKinds(t *testing.T) {
	t.Parallel()

	t.Run("tag の列挙と、選んだ VPC の所属の列挙を、種類の表の順に読む", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, netApplied(t))
		rec := netRecord()

		inv, err := enumerate(f.Run, networkDecl(t), region, memberVPCs(&rec, netRun))
		require.NoError(t, err)
		assert.Equal(t, appliedInventory(), inv)
		assert.Equal(t, []string{
			topicsKey, tagKey("vpc"),
			tagKey("subnet"), memberKey("subnet", netVPC), tagKey("route-table"), memberKey("route-table", netVPC),
			tagKey("security-group"), memberKey("security-group", netVPC), tagKey("vpc-endpoint"), memberKey("vpc-endpoint", netVPC),
		}, f.Calls)
	})

	for name, vpcs := range map[string]func([]ec2Item) []string{
		"VPC を選ぶ関数が nil":            nil,
		"選んだ VPC が 0":               func([]ec2Item) []string { return nil },
		"tag の列挙に、この run の VPC が無い": memberVPCs(nil, netPast),
	} {
		t.Run(name+"なら、所属の列挙を起動しない", func(t *testing.T) {
			t.Parallel()

			f := replicatest.NewFakeAWS(t, netApplied(t))

			inv, err := enumerate(f.Run, networkDecl(t), region, vpcs)
			require.NoError(t, err)
			assert.Equal(t, []string{topicsKey, tagKey("vpc"), tagKey("subnet"), tagKey("route-table"), tagKey("security-group"), tagKey("vpc-endpoint")}, f.Calls)
			assert.NotContains(t, strings.Join(f.Calls, "\n"), "vpc-id")

			for _, kind := range netKinds[1:] {
				assert.Empty(t, inv.members[kind], kind)
			}
		})
	}

	for _, kind := range netKinds {
		t.Run(kind+" の tag の列挙が読めなければ、在庫を返さない", func(t *testing.T) {
			t.Parallel()

			r := netApplied(t)
			r[tagKey(kind)] = replicatest.Result{Out: `{}`}
			rec := netRecord()

			inv, err := enumerate(replicatest.NewFakeAWS(t, r).Run, networkDecl(t), region, memberVPCs(&rec, netRun))
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Equal(t, inventory{}, inv)
		})
	}

	for _, kind := range netKinds[1:] {
		t.Run(kind+" の所属の列挙が拒まれれば、在庫を返さない", func(t *testing.T) {
			t.Parallel()

			r := netApplied(t)
			r[memberKey(kind, netVPC)] = rejected("UnauthorizedOperation", "Describe")
			rec := netRecord()

			inv, err := enumerate(replicatest.NewFakeAWS(t, r).Run, networkDecl(t), region, memberVPCs(&rec, netRun))
			require.ErrorIs(t, err, replica.ErrAWS)
			assert.Equal(t, inventory{}, inv)
		})
	}

	t.Run("ID で見分ける種類を宣言しない usecase は、ec2 を起動しない", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, destroyed(t))

		inv, err := enumerate(f.Run, testDecl(t), region, memberVPCs(nil, ""))
		require.NoError(t, err)
		assert.Nil(t, inv.tagged)
		assert.NotContains(t, strings.Join(f.Calls, "\n"), "ec2 ")
		assert.NotContains(t, strings.Join(f.Calls, "\n"), "sns ")
	})
}

func Test_job_present_idKinds(t *testing.T) {
	t.Parallel()

	recorded := func(t *testing.T, r map[string]replicatest.Result) *harness {
		t.Helper()

		h := netHarness(t, r)
		h.fs.Files[netRecordPath] = []byte(toJSON(t, netRecord()))

		return h
	}

	t.Run("記録と同じ集合が見えれば通し、見た endpoint の ID の一覧を書く", func(t *testing.T) {
		t.Parallel()

		h := recorded(t, netApplied(t))

		out, err, res := runNet(t, h, "present", (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sns-topic; count=1\n")
		assert.Contains(t, out, "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; count=1\n")
		assert.Equal(t, 10, strings.Count(out, "✅"), out)
		assert.JSONEq(t, string(observedJSON(t, netEndpointA, netEndpointB)), string(h.fs.Files[observedPath]))
		assert.Equal(t, os.FileMode(0o600), h.fs.Perms[observedPath])
		assert.Len(t, h.aws.Calls, 10, "topic 1・tag の列挙 5・所属の列挙 4")
	})

	t.Run("行を伏せた Report の present は、確かめがすべて通っても、見た ID の一覧を書かない", func(t *testing.T) {
		t.Parallel()

		h := recorded(t, netApplied(t))
		h.fs.Files[observedPath] = []byte("old")

		var out bytes.Buffer

		o := awsOpts("present")
		o.run = netRun
		j := newJob(o, networkDecl(t), h.d, &out)
		j.r.Note("鍵 " + otherKey + " が残る")

		err := j.present()
		require.NoError(t, err)
		require.ErrorIs(t, j.r.Conclude(err), replica.ErrUnpublishable)
		assert.Equal(t, 10, strings.Count(out.String(), "✅"), out.String())
		assert.NotContains(t, out.String(), "❌")
		assert.NotContains(t, h.fs.Files, observedPath)
	})

	t.Run("所属の列挙は、記録の VPC を入力にする（tag の列挙の VPC が違っても）", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[tagKey("vpc")] = netList(t, "vpc", netElement("vpc", netOtherVPC, netRun, map[string]any{"VpcId": netOtherVPC}))
		h := recorded(t, r)

		_, err, res := runNet(t, h, "present", (*job).present)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, h.aws.Calls, memberKey("subnet", netVPC))
		assert.NotContains(t, h.fs.Files, observedPath)
	})

	for name, edit := range map[string]func(t *testing.T, r map[string]replicatest.Result){
		"endpoint の1つが failed": func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			list := netList(t, "vpc-endpoint", netElement("vpc-endpoint", netEndpointA, netRun, map[string]any{"State": "failed"}), netElement("vpc-endpoint", netEndpointB, netRun, nil))
			r[tagKey("vpc-endpoint")], r[memberKey("vpc-endpoint", netVPC)] = list, list
		},
		"所属に、tag を持たない subnet が在る": func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[memberKey("subnet", netVPC)] = netList(t, "subnet",
				netElement("subnet", netSubnetA, netRun, nil), netElement("subnet", netSubnetC, netRun, nil), netElement("subnet", "subnet-"+netStray, "", nil))
		},
		"topic がこの run の名前で見えない": func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[topicsKey] = topics(t, "tabp-sandbox-notify")
		},
	} {
		t.Run(name+"なら NG で、見た ID の一覧を書かない", func(t *testing.T) {
			t.Parallel()

			r := netApplied(t)
			edit(t, r)
			h := recorded(t, r)

			_, err, res := runNet(t, h, "present", (*job).present)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.NotContains(t, h.fs.Files, observedPath)
		})
	}

	t.Run("見た ID の一覧を書けなければ replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := recorded(t, netApplied(t))
		h.fs.FailWrite[observedPath] = true

		_, err, _ := runNet(t, h, "present", (*job).present)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("記録が無ければ、所属の列挙を起動せず、見えた数を出してから errUnrecorded で、見た ID の一覧を書かない", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netApplied(t))

		out, err, res := runNet(t, h, "present", (*job).present)
		require.ErrorIs(t, err, errUnrecorded)
		require.NoError(t, res)
		assert.Contains(t, out, "⚠️ apply の記録が無いので、記録した名前との突き合わせをしない\n")
		assert.Equal(t, 5, strings.Count(out, "⚠️ apply の記録が無いので、この run の tag を持つ資源を、記録の ID と比べられない\n"))
		assert.Contains(t, out, "診断: kind=residue; resource=vpc-endpoint; count=2\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sns-topic; count=1\n")
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "vpc-id")
		assert.Len(t, h.aws.Calls, 6)
		assert.NotContains(t, h.fs.Files, observedPath)
	})

	t.Run("tag の列挙が拒まれれば、確かめの行を出さずに aws の失敗を返す", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[tagKey("security-group")] = rejected("UnauthorizedOperation", "DescribeSecurityGroups")

		out, err, _ := runNet(t, recorded(t, r), "present", (*job).present)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Empty(t, out)
	})
}

func Test_job_residue_idKinds(t *testing.T) {
	t.Parallel()

	t.Run("記録の ID と正の対照が見た ID がどれも NotFound で、tag と所属の列挙が空で、正の対照が 0 なら通る", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netDestroyed(t)).proven(t)

		out, err, res := runNet(t, h, "residue", (*job).residue)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 複製の接頭辞の topic は残っていない\n")
		assert.Equal(t, 5, strings.Count(out, "✅ 名指しの読み取り・run の tag・VPC の所属のどれにも残っていない\n"))
		assert.NotContains(t, out, "⚠️")
		assert.Len(t, h.aws.Calls, 18, "topic 1・tag の列挙 5・所属の列挙 4・記録の ID の名指し 6・endpoint の名指し 2")
		assert.Contains(t, h.aws.Calls, memberKey("vpc-endpoint", netVPC))
	})

	for name, c := range map[string]struct {
		edit func(t *testing.T, r map[string]replicatest.Result)
		want string
	}{
		"記録の VPC の名指しが成功する": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("vpc", netVPC)] = netList(t, "vpc", netElement("vpc", netVPC, "", nil))
		}, "❌ 余剰: ID を名指した資源（記録の ID か、正の対照が見た ID）が destroy の後に残っている\n診断: kind=residue; resource=vpc; count=1\n"},
		"tag の列挙に、この run の subnet が残る": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[tagKey("subnet")] = netList(t, "subnet", netElement("subnet", "subnet-"+netStray, netRun, map[string]any{"VpcId": netOtherVPC}))
		}, "❌ 余剰: この run の tag を持つ資源が destroy の後に残っている\n診断: kind=residue; resource=subnet; count=1\n"},
		"所属の列挙に、tag を持たない Security Group が残る": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[memberKey("security-group", netVPC)] = netList(t, "security-group", defaultSG(), netElement("security-group", "sg-"+netStray, "", nil))
		}, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=security-group; count=1\n"},
		"過去の run の tag の Route Table が在る": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[tagKey("route-table")] = netList(t, "route-table", netElement("route-table", "rtb-"+netStray, netPast, map[string]any{"VpcId": netOtherVPC}))
		}, "❌ 余剰: 過去の run の tag を持つ資源が残っている\n診断: kind=residue; resource=route-table; count=1\n"},
		"deleted の endpoint が名指しで返る": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("vpc-endpoint", netEndpointB)] = netList(t, "vpc-endpoint", netElement("vpc-endpoint", netEndpointB, netRun, map[string]any{"State": "deleted"}))
		}, "診断: kind=residue; resource=vpc-endpoint; count=1\n⚠️ 残っている資源のうち、状態が deleted か deleting のもの（残存に数えている）\n診断: kind=residue; resource=vpc-endpoint; count=1\n"},
		"この run の名前の topic が残る": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[topicsKey] = topics(t, netTopic)
		}, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=sns-topic; count=1\n"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			r := netDestroyed(t)
			c.edit(t, r)

			out, err, res := runNet(t, netHarness(t, r).proven(t), "residue", (*job).residue)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, c.want)
		})
	}

	for name, c := range map[string]struct {
		edit func(t *testing.T, r map[string]replicatest.Result)
		want error
	}{
		"記録の ID の名指しが、種類の違う NotFound の code で拒まれる": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("subnet", netSubnetA)] = rejected("InvalidVpcID.NotFound", "DescribeSubnets")
		}, replica.ErrAWS},
		"記録の VPC の名指しが、その種類の NotFound の code で、別の操作の名前で拒まれる": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("vpc", netVPC)] = rejected("InvalidVpcID.NotFound", "DescribeSubnets")
		}, replica.ErrAWS},
		"記録の ID の名指しが、NotFound でない理由で拒まれる": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("security-group", netEndSG)] = rejected("UnauthorizedOperation", "DescribeSecurityGroups")
		}, replica.ErrAWS},
		"記録の ID の名指しが、成功して空を返す": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("vpc", netVPC)] = netList(t, "vpc")
		}, replica.ErrResponse},
		"endpoint の名指しが、成功して違う ID を返す": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[idKey("vpc-endpoint", netEndpointA)] = netList(t, "vpc-endpoint", netElement("vpc-endpoint", netEndpointB, netRun, nil))
		}, replica.ErrResponse},
		"所属の列挙が拒まれる": {func(t *testing.T, r map[string]replicatest.Result) {
			t.Helper()

			r[memberKey("subnet", netVPC)] = rejected("InvalidVpcID.NotFound", "DescribeSubnets")
		}, replica.ErrAWS},
	} {
		t.Run(name+"なら、確かめの行を出さずに、その error", func(t *testing.T) {
			t.Parallel()

			r := netDestroyed(t)
			c.edit(t, r)

			out, err, _ := runNet(t, netHarness(t, r).proven(t), "residue", (*job).residue)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, out)
		})
	}

	t.Run("正の対照が見た ID の一覧が無ければ、endpoint を名指さず、その空を数えずに errUnproven", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netDestroyed(t)).proven(t)
		delete(h.fs.Files, observedPath)

		out, err, res := runNet(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, errUnproven)
		require.NoError(t, res)
		assert.Equal(t, 1, strings.Count(out, "⚠️"))
		assert.True(t, strings.HasSuffix(out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=vpc-endpoint; count=0\n"), out)
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "--vpc-endpoint-ids")
	})

	for name, stale := range map[string]func(h *harness){
		"前の run の一覧": func(h *harness) {
			h.fs.Files[observedPath] = []byte(strings.Replace(string(observedJSON(t, netEndpointA, netEndpointB)), netRun, netPast, 1))
		},
		"この run の値の一覧": func(h *harness) { h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB) },
		"読めない一覧":       func(h *harness) { h.fs.FailRead[observedPath] = true },
		"JSON でない一覧":   func(h *harness) { h.fs.Files[observedPath] = []byte("x") },
	} {
		t.Run("所属で見分ける種類を宣言しない usecase は、作業ディレクトリに"+name+"が残っていても、読まずに照合する", func(t *testing.T) {
			t.Parallel()

			h := netHarness(t, map[string]replicatest.Result{
				tagKey("vpc"): netList(t, "vpc"), idKey("vpc", netVPC): rejected(ec2Calls["vpc"].notFound[0], ec2Calls["vpc"].operation),
			})
			h.fs.Files[netRecordPath] = []byte(toJSON(t, vpcOnlyRecord()))
			h.fs.Files[netPresent] = []byte("0\n")
			h.fs.Files[provenPath] = fingerprintOf(vpcOnlyDecl(t), region)
			stale(h)

			readFile := h.d.readFile
			h.d.readFile = func(path string) ([]byte, error) {
				assert.NotEqual(t, observedPath, path)

				return readFile(path)
			}

			var out bytes.Buffer

			o := awsOpts("residue")
			o.run = netRun
			j := &job{o: o, decl: vpcOnlyDecl(t), d: h.d, r: replica.NewReport(&out)}

			require.NoError(t, j.residue())
			require.NoError(t, j.r.Result())
			assertNetPublic(t, out.String())
			assert.Equal(t, "✅ 名指しの読み取り・run の tag・VPC の所属のどれにも残っていない\n診断: kind=residue; resource=vpc; count=0\n", out.String())
			assert.Equal(t, []string{tagKey("vpc"), idKey("vpc", netVPC)}, h.aws.Calls)
		})
	}

	t.Run("正の対照が見た ID の一覧を読めなければ、aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil).proven(t)
		h.fs.Files[observedPath] = observedJSON(t, netEndpointA)

		out, err, _ := runNet(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, out)
		assert.Empty(t, h.aws.Calls)
	})

	for name, edit := range map[string]func(h *harness){
		"正の対照の結果が 1":   func(h *harness) { h.fs.Files[netPresent] = []byte("1\n") },
		"正の対照の結果が無い":   func(h *harness) { delete(h.fs.Files, netPresent) },
		"正の対照の結果を読めない": func(h *harness) { h.fs.FailRead[netPresent] = true },
	} {
		t.Run(name+"なら、どの種類の空も数えずに errUnproven", func(t *testing.T) {
			t.Parallel()

			h := netHarness(t, netDestroyed(t)).proven(t)
			edit(h)

			out, err, res := runNet(t, h, "residue", (*job).residue)
			require.ErrorIs(t, err, errUnproven)
			require.NoError(t, res)
			assert.Equal(t, 6, strings.Count(out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n"), "topic と、ID で見分ける5種類")
			assert.NotContains(t, out, "✅")
		})
	}

	t.Run("記録が無く、どの列挙も空なら、名指しも所属の列挙もせず、空を数えずに errUnrecorded", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netDestroyed(t))
		h.fs.Files[netPresent] = []byte("0\n")
		h.fs.Files[provenPath] = fingerprintOf(networkDecl(t), region)
		h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB)

		out, err, res := runNet(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, errUnrecorded)
		require.NoError(t, res)
		assert.Equal(t, 5, strings.Count(out, "⚠️ apply の記録が無いので、空の列挙を「残っていない」と数えない\n"))
		assert.NotContains(t, out, "✅")
		assert.Equal(t, []string{topicsKey, tagKey("vpc"), tagKey("subnet"), tagKey("route-table"), tagKey("security-group"), tagKey("vpc-endpoint")}, h.aws.Calls)
	})

	t.Run("記録が無く、どの種類にもこの run の資源が在れば、tag で見つけた VPC の所属まで列挙し、余剰を出し切ってから errUnrecorded", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netApplied(t))

		out, err, res := runNet(t, h, "residue", (*job).residue)
		require.ErrorIs(t, err, errUnrecorded)
		require.ErrorIs(t, res, replica.ErrNG)

		for kind, n := range map[string]string{"vpc": "1", "subnet": "2", "route-table": "1", "security-group": "2", "vpc-endpoint": "2"} {
			assert.Contains(t, out, "❌ 余剰: この run の tag を持つ資源が destroy の後に残っている\n診断: kind=residue; resource="+kind+"; count="+n+"\n")
		}

		assert.Contains(t, out, "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=security-group; count=2\n")
		assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=sns-topic; count=1\n")
		assert.Contains(t, h.aws.Calls, memberKey("route-table", netVPC))
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "-ids ")
	})
}

func Test_execute_unrecordedIDs(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"present", "residue"} {
		for name, responses := range map[string]func(*testing.T) map[string]replicatest.Result{"どの列挙も空": netDestroyed, "どの種類にも資源が在る": netApplied} {
			t.Run("記録の無い run の "+mode+" は、"+name+"とき、見つけたものを出してから 2 で終え、結果に 2 を書く", func(t *testing.T) {
				t.Parallel()

				h := netHarness(t, responses(t))

				var out bytes.Buffer

				assert.Equal(t, 2, execute(netArgs(mode), &out, h.d), out.String())
				assert.Equal(t, "2\n", string(h.fs.Files[resultPath(mode)]))
				assert.Contains(t, out.String(), errUnrecorded.Error()+"\n")
				assert.Contains(t, out.String(), "診断: kind=residue; resource=vpc-endpoint; count=")
				assert.NotContains(t, h.fs.Files, observedPath)
				assertNetPublic(t, out.String())
			})
		}
	}

	t.Run("記録の在る run は、present が 0 で一覧を書き、destroy の後の residue が 0", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netApplied(t))
		h.fs.Files[netRecordPath] = []byte(toJSON(t, netRecord()))

		var out bytes.Buffer

		require.Equal(t, 0, execute(netArgs("present"), &out, h.d), out.String())
		require.Equal(t, "0\n", string(h.fs.Files[netPresent]))
		require.Contains(t, h.fs.Files, observedPath)

		maps.Copy(h.aws.Responses, netDestroyed(t))

		out.Reset()

		assert.Equal(t, 0, execute(netArgs("residue"), &out, h.d), out.String())
		assert.Equal(t, "0\n", string(h.fs.Files[resultPath("residue")]))
	})

	t.Run("state-backend の、記録の無い run の present と residue は、いまの判定（0）のまま", func(t *testing.T) {
		t.Parallel()

		applied := destroyed(t)
		rec := testRecord()
		applied["s3api list-buckets"] = names(t, "Buckets", "Name", rec.Buckets()...)
		applied["kms list-aliases"] = names(t, "Aliases", "AliasName", rec.Resources["kms-alias"]...)
		applied["iam list-roles"] = names(t, "Roles", "RoleName", rec.Resources["iam-role"]...)
		key(t, applied, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		key(t, applied, outputKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))

		for mode, responses := range map[string]map[string]replicatest.Result{"present": applied, "residue": destroyed(t)} {
			h := newHarness(t, responses)

			var out bytes.Buffer

			assert.Equal(t, 0, execute([]string{mode, "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work}, &out, h.d), out.String())
			assert.Equal(t, "0\n", string(h.fs.Files[resultPath(mode)]), mode)
			assert.NotContains(t, out.String(), errUnrecorded.Error())
			assert.NotContains(t, h.fs.Files, observedPath)
		}
	})
}

func Test_execute_idKinds(t *testing.T) {
	t.Parallel()

	stray := netElement("vpc-endpoint", "vpce-"+netStray, "", nil)

	const memberSurplus = "❌ 余剰: VPC に属する資源が destroy の後に残っている（VPC が一緒に作るものを除く）\n診断: kind=residue; resource=vpc-endpoint; count=1\n"

	t.Run("tag の列挙は空で、所属の列挙にだけ、記録に無い endpoint が残れば、residue は 1", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[memberKey("vpc-endpoint", netVPC)] = netList(t, "vpc-endpoint", stray)

		h := netHarness(t, r).proven(t)

		var out bytes.Buffer

		assert.Equal(t, 1, execute(netArgs("residue"), &out, h.d), out.String())
		assert.Equal(t, "1\n", string(h.fs.Files[resultPath("residue")]))
		assert.Contains(t, out.String(), memberSurplus)
		assert.Equal(t, 1, strings.Count(out.String(), "❌ 余剰"), out.String())
		assert.Equal(t, 4, strings.Count(out.String(), "✅ 名指しの読み取り・run の tag・VPC の所属のどれにも残っていない\n"))
		assert.Contains(t, h.aws.Calls, idKey("vpc-endpoint", netEndpointA))
		assertNetPublic(t, out.String())
	})

	t.Run("endpoint が、所属の列挙でだけ pending なら、present は 1 で、見た ID の一覧を書かない", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[memberKey("vpc-endpoint", netVPC)] = netList(t, "vpc-endpoint",
			netElement("vpc-endpoint", netEndpointA, netRun, map[string]any{"State": "pending"}), netElement("vpc-endpoint", netEndpointB, netRun, nil))

		h := netHarness(t, r)
		h.fs.Files[netRecordPath] = []byte(toJSON(t, netRecord()))

		var out bytes.Buffer

		assert.Equal(t, 1, execute(netArgs("present"), &out, h.d), out.String())
		assert.Equal(t, "1\n", string(h.fs.Files[netPresent]))
		assert.NotContains(t, h.fs.Files, observedPath)
		assert.Contains(t, out.String(), "❌ 記録の VPC に属する資源に、available でないものが在る\n診断: kind=residue; resource=vpc-endpoint; count=1\n")
		assertNetPublic(t, out.String())
	})

	for name, raw := range map[string]string{
		"同じ種類の key が2つ在る": `{"project":"` + netRun + `","resources":{"vpc-endpoint":["vpce-` + netStray + `","` + netEndpointB + `"],"vpc-endpoint":["` +
			netEndpointA + `","` + netEndpointB + `"]}}`,
		"ID が重なる": `{"project":"` + netRun + `","resources":{"vpc-endpoint":["` + netEndpointA + `","` + netEndpointA + `"]}}`,
	} {
		t.Run("正の対照が見た ID の一覧に、"+name+"なら、residue は aws を起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := netHarness(t, netDestroyed(t)).proven(t)
			h.fs.Files[observedPath] = []byte(raw)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(netArgs("residue"), &out, h.d), out.String())
			assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
			assert.Empty(t, h.aws.Calls)
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
			assertNetPublic(t, out.String())
		})
	}

	t.Run("正の対照は 0 で、見た ID の一覧が無く、所属の列挙に endpoint が残れば、residue は余剰を出して 2", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[memberKey("vpc-endpoint", netVPC)] = netList(t, "vpc-endpoint", stray)

		h := netHarness(t, r).proven(t)
		delete(h.fs.Files, observedPath)

		var out bytes.Buffer

		assert.Equal(t, 2, execute(netArgs("residue"), &out, h.d), out.String())
		assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
		assert.Contains(t, out.String(), memberSurplus)
		assert.Contains(t, out.String(), "⚠️ 正の対照が見た ID の一覧が無いので、ID を名指して読んでいない（見えた余剰のほかを判定できない）\n診断: kind=residue; resource=vpc-endpoint\n")
		assert.Contains(t, out.String(), errUnproven.Error()+"\n")
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "--vpc-endpoint-ids")
		assert.Contains(t, h.aws.Calls, idKey("vpc", netVPC))
		assertNetPublic(t, out.String())
	})

	t.Run("tag の列挙の応答が、資源入りの list と空の list を同じ key で持てば、residue は 2", func(t *testing.T) {
		t.Parallel()

		r := netDestroyed(t)
		r[tagKey("subnet")] = replicatest.Result{Out: `{"Subnets":[` + toJSON(t, netElement("subnet", "subnet-"+netStray, netRun, nil)) + `],"Subnets":[]}`}

		h := netHarness(t, r).proven(t)

		var out bytes.Buffer

		assert.Equal(t, 2, execute(netArgs("residue"), &out, h.d), out.String())
		assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
		assert.Contains(t, out.String(), replica.ErrResponse.Error())
		assert.NotContains(t, out.String(), "✅")
		assertNetPublic(t, out.String())
	})

	t.Run("topic の一覧の応答が、資源入りの Topics と空の Topics を持てば、present は 2", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[topicsKey] = replicatest.Result{Out: `{"Topics":[{"TopicArn":"arn:aws:sns:ap-northeast-1:111111111111:` + netTopic + `"}],"Topics":[]}`}

		h := netHarness(t, r)
		h.fs.Files[netRecordPath] = []byte(toJSON(t, netRecord()))

		var out bytes.Buffer

		assert.Equal(t, 2, execute(netArgs("present"), &out, h.d), out.String())
		assert.Equal(t, "2\n", string(h.fs.Files[netPresent]))
		assert.NotContains(t, h.fs.Files, observedPath)
	})

	t.Run("present は、列挙の前に、前の結果を 2 で置き直し、前の一覧を消す（列挙が失敗し、終わりの結果の書き込みも失敗しても、前の 0 と一覧が残らない）", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[tagKey("subnet")] = rejected("UnauthorizedOperation", "DescribeSubnets")

		h := netHarness(t, r).proven(t)

		writes := 0
		h.d.writeFile = func(path string, data []byte, perm os.FileMode) error {
			if path == netPresent {
				if writes++; writes > 1 {
					return os.ErrPermission
				}

				assert.Empty(t, h.aws.Calls, "置き直しは、列挙の前")
			}

			return h.fs.WriteFile(path, data, perm)
		}

		var out bytes.Buffer

		assert.Equal(t, 2, execute(netArgs("present"), &out, h.d), out.String())
		assert.Equal(t, "2\n", string(h.fs.Files[netPresent]))
		assert.NotContains(t, h.fs.Files, observedPath)
		assert.NotEmpty(t, h.aws.Calls)
	})

	for name, fail := range map[string]func(h *harness){
		"結果の置き直しの書き込み": func(h *harness) { h.fs.FailWrite[netPresent] = true },
		"結果の置き場の作成":    func(h *harness) { h.fs.FailMkdir = true },
		"前の一覧の削除":      func(h *harness) { h.fs.FailRemove = true },
	} {
		t.Run("present は、"+name+"に失敗すれば、aws を起動せず replica.ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			h := netHarness(t, netApplied(t)).proven(t)
			fail(h)

			out, err, _ := runNet(t, h, "present", (*job).present)
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, out)
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("present は、結果を置き直せなければ、前の結果の 0 と前の一覧を消してから止まる", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, netApplied(t)).proven(t)
		h.fs.Files[observedPath] = []byte(`{}`)
		h.fs.FailWrite[netPresent] = true

		_, err, _ := runNet(t, h, "present", (*job).present)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.NotContains(t, h.fs.Files, netPresent)
		assert.NotContains(t, h.fs.Files, observedPath)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("空の一覧を受ける種類を持たない宣言（state-backend）の present は、結果も一覧も置き直さない", func(t *testing.T) {
		t.Parallel()

		applied := destroyed(t)
		rec := testRecord()
		applied["s3api list-buckets"] = names(t, "Buckets", "Name", rec.Buckets()...)
		applied["kms list-aliases"] = names(t, "Aliases", "AliasName", rec.Resources["kms-alias"]...)
		applied["iam list-roles"] = names(t, "Roles", "RoleName", rec.Resources["iam-role"]...)
		key(t, applied, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		key(t, applied, outputKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))

		h := newHarness(t, applied).withRecord(t, rec)
		h.fs.Files[observedPath] = []byte("x")
		h.fs.FailRemove, h.fs.FailMkdir = true, true
		h.fs.FailWrite[resultPath("present")] = true

		out, err, res := runJob(t, h, awsOpts("present"), (*job).present)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 記録した資源が、すべてこの run の資源として見える")
		assert.Equal(t, "x", string(h.fs.Files[observedPath]))
		assert.NotContains(t, h.fs.Files, resultPath("present"))
	})

	t.Run("-role-arn を省いた apply が、ID の種類の記録を書き、その記録で present が通る", func(t *testing.T) {
		t.Parallel()

		const state = "-state=" + work + "/replica.tfstate"

		outputs := map[string]any{"region": map[string]any{"value": region}}
		for name, value := range netRecord().Outputs {
			outputs[name] = map[string]any{"value": value}
		}

		h := netHarness(t, netApplied(t))
		h.tf = replicatest.NewFakeTF(t,
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}},
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"apply", "-auto-approve", "-input=false", "-json", state, "-var=project=" + netRun}},
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"output", "-json", state}, Out: toJSON(t, outputs)},
		)
		h.d.terraform = h.tf.Run
		h.fs.Files[lockPath] = []byte("lock")
		h.fs.Files[netPresent] = []byte("0\n")

		var out bytes.Buffer

		args := []string{"apply", "-decl", "decl.json", "-region", region, "-run", netRun, "-work", work, "-fixture", fixture, "-lock", lockPath}

		require.Equal(t, 0, execute(args, &out, h.d), out.String())
		assert.Equal(t, "✅ fixture を apply し、複製の名前を記録した\n", out.String())
		assert.Equal(t, "0\n", string(h.fs.Files[resultPath("apply")]))
		assert.Equal(t, "2\n", string(h.fs.Files[netPresent]), "apply は、前の run の正の対照の結果を置き直す")
		assert.Empty(t, h.aws.Calls)

		var rec replica.Record
		require.NoError(t, json.Unmarshal(h.fs.Files[netRecordPath], &rec))
		assert.Equal(t, netRecord(), rec)
		assert.NotNil(t, rec.Resources["vpc-endpoint"])
		assert.Empty(t, rec.Resources["vpc-endpoint"])
		assert.Contains(t, string(h.fs.Files[netRecordPath]), `"vpc-endpoint": []`)

		out.Reset()

		require.Equal(t, 0, execute(netArgs("present"), &out, h.d), out.String())
		assert.Equal(t, "0\n", string(h.fs.Files[netPresent]))
		assert.JSONEq(t, string(observedJSON(t, netEndpointA, netEndpointB)), string(h.fs.Files[observedPath]))
		assert.Contains(t, out.String(), "✅ 記録した資源が、すべてこの run の資源として見える\n診断: kind=residue; count=1\n")
		assertNetPublic(t, out.String())
	})
}

func Test_job_apply_observed(t *testing.T) {
	t.Parallel()

	failedInit := replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}, Code: 1}

	apply := func(t *testing.T, h *harness, d declaration, run string) error {
		t.Helper()

		h.fs.Files[lockPath] = []byte("lock")

		o := tfOpts("apply")
		o.run, o.roleARN = run, ""

		var out bytes.Buffer

		return (&job{o: o, decl: d, d: h.d, r: replica.NewReport(&out)}).apply()
	}

	t.Run("所属で見分ける種類を宣言する usecase は、terraform を起動する前に、前の run の、正の対照が見た ID の一覧を消す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil, failedInit)
		h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB)
		h.fs.Files[netPresent] = []byte("0\n")

		require.ErrorIs(t, apply(t, h, networkDecl(t), netRun), replica.ErrTerraform)
		assert.NotContains(t, h.fs.Files, observedPath)
		assert.Equal(t, "2\n", string(h.fs.Files[netPresent]))
	})

	t.Run("一覧が無ければ、そのまま terraform を起動する", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil, failedInit)

		require.ErrorIs(t, apply(t, h, networkDecl(t), netRun), replica.ErrTerraform)
		assert.Equal(t, 1, h.tf.Used())
	})

	t.Run("一覧を消せなければ、terraform を起動せず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[observedPath] = observedJSON(t, netEndpointA, netEndpointB)
		h.fs.FailRemove = true

		require.ErrorIs(t, apply(t, h, networkDecl(t), netRun), replica.ErrPrecondition)
		assert.Zero(t, h.tf.Used())
		assert.Contains(t, h.fs.Files, observedPath)
	})

	t.Run("所属で見分ける種類を宣言しない usecase は、一覧に触れない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			d   declaration
			run string
		}{"state-backend": {testDecl(t), thisRun}, "空の一覧を受ける名前の種類だけ": {noDeleteDecl(t), noDeleteRun}} {
			h := newHarness(t, nil, failedInit)
			h.fs.Files[observedPath] = []byte("x")
			h.fs.FailRemove = true

			require.ErrorIs(t, apply(t, h, c.d, c.run), replica.ErrTerraform, name)
			assert.Equal(t, "x", string(h.fs.Files[observedPath]), name)
		}
	})
}

func Test_classify_idKinds(t *testing.T) {
	t.Parallel()

	t.Run("tag の列挙と所属の列挙に出た資源を、同じ ID を1回だけ、VPC が一緒に作るものも除かずに、消さない余剰に数える", func(t *testing.T) {
		t.Parallel()

		inv := appliedInventory()
		inv.members["vpc-endpoint"][0].state = "deleting"
		inv.tagged["vpc-endpoint"][0].state = "deleting"

		set, kept := classify(networkDecl(t), inv, nil, region, now)

		assert.Equal(t, map[string]int{"vpc": 1, "subnet": 2, "route-table": 2, "security-group": 3, "vpc-endpoint": 2, "sns-topic": 1}, set.Undeletable)
		assert.Empty(t, set.Deletable)
		assert.Contains(t, kept, held{Resource: "security-group", ID: netDefaultSG, Reason: heldNoDelete})
		assert.Contains(t, kept, held{Resource: "route-table", ID: netMainRoute, Reason: heldNoDelete})
		assert.Contains(t, kept, held{Resource: "vpc-endpoint", ID: netEndpointA, State: "deleting", Reason: heldNoDelete})
		assert.Contains(t, kept, held{Resource: "vpc-endpoint", ID: netEndpointB, State: "available", Reason: heldNoDelete})
		assert.Contains(t, kept, held{Resource: "sns-topic", ID: netTopic, Reason: heldNoDelete})
		assert.Len(t, kept, 11)
	})

	t.Run("どの列挙も空なら、消さない余剰は無い", func(t *testing.T) {
		t.Parallel()

		set, kept := classify(networkDecl(t), destroyedInventory(), nil, region, now)

		assert.Empty(t, set.Undeletable)
		assert.Empty(t, kept)
	})
}

func Test_job_leftoversReport_idKinds(t *testing.T) {
	t.Parallel()

	network := func(t *testing.T, responses map[string]replicatest.Result) (*harness, string) {
		t.Helper()

		h, dir := reportHarness(t, responses)
		h.d.readFile = func(path string) ([]byte, error) {
			if path == "decl.json" {
				return []byte(networkJSON), nil
			}

			return os.ReadFile(path)
		}

		return h, dir
	}

	t.Run("run を問わない tag の列挙と、tag で見つけた VPC の全部の所属の列挙を、除かずに報告へ載せ、消さない余剰で 1", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[tagKey("vpc")] = netList(t, "vpc", netElement("vpc", netVPC, netPast, nil), netElement("vpc", netOtherVPC, "hand-made", map[string]any{"VpcId": netOtherVPC}))

		for _, kind := range netKinds[1:] {
			r[memberKey(kind, netOtherVPC)] = netList(t, kind)
		}

		r[memberKey("subnet", netOtherVPC)] = netList(t, "subnet", netElement("subnet", "subnet-"+netStray, "", map[string]any{"VpcId": netOtherVPC}))
		h, dir := network(t, r)

		var out bytes.Buffer

		assert.Equal(t, 1, execute(reportArgs(dir), &out, h.d), out.String())
		assert.NotContains(t, out.String(), "⚠️")
		assert.Contains(t, out.String(), "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=security-group; count=3\n")
		assert.Contains(t, out.String(), "診断: kind=residue; resource=subnet; count=3\n")
		assert.Contains(t, out.String(), "診断: kind=residue; resource=vpc; count=2\n")
		assert.Contains(t, h.aws.Calls, memberKey("vpc-endpoint", netOtherVPC))
		assertNetPublic(t, strings.ReplaceAll(out.String(), dir, ""))

		raw, err := os.ReadFile(filepath.Join(dir, reportFile))
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Contains(t, got.Undeletable, held{Resource: "security-group", ID: netDefaultSG, Reason: heldNoDelete})
		assert.Contains(t, got.Undeletable, held{Resource: "subnet", ID: "subnet-" + netStray, Reason: heldNoDelete})
		assert.Contains(t, got.Undeletable, held{Resource: "vpc-endpoint", ID: netEndpointA, State: "available", Reason: heldNoDelete})
		assert.Equal(t, 1, strings.Count(string(raw), `"`+netSubnetA+`"`), "2つの経路に出た同じ ID は1回だけ")
	})

	t.Run("どの列挙も空なら、宣言した種類の全部の空を「残っていない」と数えず、所属の列挙を起動せずに、報告を書いた後に 2", func(t *testing.T) {
		t.Parallel()

		h, dir := network(t, netDestroyed(t))

		var out bytes.Buffer

		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d), out.String())
		assert.Equal(t, 6, strings.Count(out.String(), "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n"), "ID で見分ける5種類と topic")
		assert.Contains(t, out.String(), errUnproven.Error()+"\n")
		assert.NotContains(t, strings.Join(h.aws.Calls, "\n"), "vpc-id")

		_, err := os.Stat(filepath.Join(dir, reportFile))
		require.NoError(t, err)
	})

	t.Run("ID で見分ける種類の1つだけが空でも、その種類の行を出して 2", func(t *testing.T) {
		t.Parallel()

		r := netApplied(t)
		r[tagKey("vpc-endpoint")], r[memberKey("vpc-endpoint", netVPC)] = netList(t, "vpc-endpoint"), netList(t, "vpc-endpoint")
		h, dir := network(t, r)

		var out bytes.Buffer

		_, err := run(reportArgs(dir), &out, h.d)
		require.ErrorIs(t, err, errUnproven)
		assert.Equal(t, 2, strings.Count(out.String(), "⚠️"))
		assert.Contains(t, out.String(), "⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）\n診断: kind=residue; resource=vpc-endpoint; count=0\n")
	})
}

func Test_declaresEmptyOK_idKinds(t *testing.T) {
	t.Parallel()

	d := networkDecl(t)
	assert.True(t, declaresEmptyOK(d))

	delete(d.Kinds, "sns-topic")
	assert.True(t, declaresEmptyOK(d), "名前で見分ける種類が無くても、ID で見分ける種類は空の一覧を受ける")

	t.Run("ID で見分ける種類だけを宣言する usecase も、正の対照の結果を読む", func(t *testing.T) {
		t.Parallel()

		h := netHarness(t, nil)
		j := &job{o: awsOpts("residue"), decl: d, d: h.d}

		assert.False(t, j.presentPassed())

		h.fs.Files[netPresent] = []byte("0\n")
		h.fs.Files[provenPath] = fingerprintOf(d, region)
		assert.True(t, j.presentPassed())
	})
}
