package replica_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// 合成の値。ID で見分ける種類の、この run の資源。
const (
	networkRun = "itpa1a2b3c"
	netVPC     = "vpc-0a000000000000001"
	netSubnetA = "subnet-0a000000000000001"
	netSubnetC = "subnet-0a000000000000002"
	netRoutes  = "rtb-0a000000000000001"
	netAppSG   = "sg-0a000000000000001"
	netEndSG   = "sg-0a000000000000002"
	netTopic   = networkRun + "-sandbox-notify"
)

func networkDecl(t *testing.T) replica.Declaration {
	t.Helper()

	d, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(replica.NetworkJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

// networkRecord は、宣言の id_outputs の順の ID と、ID を持たない endpoint の空の配列を持つ記録。
func networkRecord() replica.Record {
	return replica.Record{
		Project: networkRun, Region: region,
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

func networkOutputs(t *testing.T) map[string]any {
	t.Helper()

	out := map[string]any{"region": map[string]any{"value": region}}
	for name, value := range networkRecord().Outputs {
		out[name] = map[string]any{"value": value}
	}

	return out
}

func TestRecord_IDs(t *testing.T) {
	t.Parallel()

	rec := networkRecord()

	assert.Equal(t, []string{netSubnetA, netSubnetC}, rec.IDs("subnet"), "宣言の id_outputs の順")
	assert.Equal(t, []string{netVPC}, rec.IDs("vpc"))
	assert.Empty(t, rec.IDs("vpc-endpoint"))
	assert.Empty(t, replica.Record{}.IDs("vpc"))
}

func TestRecord_invalid_idKinds(t *testing.T) {
	t.Parallel()

	d := networkDecl(t)

	t.Run("apply が書く形の記録を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, networkRecord().Invalid(networkRun, d))
	})

	setID := func(kind string, i int, output, id string) func(r *replica.Record) {
		return func(r *replica.Record) { r.Resources[kind][i], r.Outputs[output] = id, id }
	}

	for name, c := range map[string]struct {
		edit func(r *replica.Record)
		want string
	}{
		"ID を持たない種類の key を、知らない key へ置き換えた": {func(r *replica.Record) {
			delete(r.Resources, "vpc-endpoint")
			r.Resources["x"] = []string{}
		}, "vpc-endpoint"},
		"ID を持たない種類の値が null":  {func(r *replica.Record) { r.Resources["vpc-endpoint"] = nil }, "vpc-endpoint"},
		"ID を持たない種類が ID を持つ":  {func(r *replica.Record) { r.Resources["vpc-endpoint"] = []string{"vpce-0a000000000000001"} }, "vpc-endpoint"},
		"ID を持たない種類の key が無い": {func(r *replica.Record) { delete(r.Resources, "vpc-endpoint") }, "resources"},
		"ID の種類の値が null":      {func(r *replica.Record) { r.Resources["vpc"] = nil }, "vpc"},
		"ID が1つ少ない":           {func(r *replica.Record) { r.Resources["subnet"] = r.Resources["subnet"][:1] }, "subnet"},
		"ID が1つ多い": {func(r *replica.Record) {
			r.Resources["route-table"] = append(r.Resources["route-table"], "rtb-0a000000000000002")
		}, "route-table"},
		"output を、形の合う別の ID へ差し替えた": {func(r *replica.Record) { r.Outputs["vpc_id"] = "vpc-0a000000000000009" }, "vpc_id"},
		"資源を、形の合う別の ID へ差し替えた":      {func(r *replica.Record) { r.Resources["subnet"][1] = "subnet-0a000000000000009" }, "subnet_c_id"},
		"ID が宣言の id_outputs の順でない": {func(r *replica.Record) {
			ids := r.Resources["subnet"]
			ids[0], ids[1] = ids[1], ids[0]
		}, "subnet_a_id"},
		"種類の中で ID が重なる":      {setID("security-group", 1, "endpoint_security_group_id", netAppSG), "endpoint_security_group_id"},
		"別の種類の ID の形":        {setID("vpc", 0, "vpc_id", "vpce-0a000000000000001"), "vpc_id"},
		"ID が 7 桁":           {setID("route-table", 0, "route_table_id", "rtb-0a00000"), "route_table_id"},
		"ID が 18 桁":          {setID("route-table", 0, "route_table_id", "rtb-0a0000000000000001"), "route_table_id"},
		"ID が大文字":            {setID("security-group", 0, "app_security_group_id", "sg-0A000000000000001"), "app_security_group_id"},
		"ID が空":              {setID("vpc", 0, "vpc_id", ""), "vpc_id"},
		"output が無い":         {func(r *replica.Record) { delete(r.Outputs, "route_table_id") }, "route_table_id"},
		"宣言が名指さない output":    {func(r *replica.Record) { r.Outputs["vpc_endpoint_id"] = "vpce-0a000000000000001" }, "outputs"},
		"別の run の topic の名前": {func(r *replica.Record) { r.Resources["sns-topic"][0] = "itpa9z8y7x-sandbox-notify" }, "sns-topic の sandbox-notify"},
		"宣言に無い種類が、宣言した種類の代わりに在る": {func(r *replica.Record) { delete(r.Resources, "vpc"); r.Resources["kms-key"] = []string{} }, "vpc"},
	} {
		t.Run(name+"記録を、その欄の理由で落とす", func(t *testing.T) {
			t.Parallel()

			rec := networkRecord()
			c.edit(&rec)
			assert.Equal(t, c.want, rec.Invalid(networkRun, d))
		})
	}

	t.Run("ID は 8 桁と 17 桁を受ける", func(t *testing.T) {
		t.Parallel()

		for _, id := range []string{"rtb-0a000000", "rtb-0a000000000000009"} {
			rec := networkRecord()
			setID("route-table", 0, "route_table_id", id)(&rec)
			assert.Empty(t, rec.Invalid(networkRun, d), id)
		}
	})
}

func TestReadRecord_idKinds(t *testing.T) {
	t.Parallel()

	d := networkDecl(t)
	path := filepath.Join(work, replica.RecordFile)

	read := func(raw string) (replica.Record, bool, error) {
		h := newHarness()
		h.fs.Files[path] = []byte(raw)

		return replica.ReadRecord(h.fs.ReadFile, work, networkRun, d)
	}

	t.Run("ID を持たない種類の空の配列を、空の配列のまま読む", func(t *testing.T) {
		t.Parallel()

		rec, found, err := read(toJSON(t, networkRecord()))
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, networkRecord(), rec)
	})

	for name, c := range map[string]struct{ old, new string }{
		"resources の中の、同じ種類の key が2回（後ろが正しい）": {`"vpc":["` + netVPC + `"]`, `"vpc":["vpc-0f000000000000009"],"vpc":["` + netVPC + `"]`},
		"outputs の中の、同じ名前が2回（後ろが正しい）":         {`"vpc_id":"` + netVPC + `"`, `"vpc_id":"vpc-0f000000000000009","vpc_id":"` + netVPC + `"`},
		"最上位の project が2回（後ろが正しい）":            {`"project":"` + networkRun + `"`, `"project":"itpa9z8y7x","project":"` + networkRun + `"`},
		"最上位の resources が2回（前が空）":             {`"resources":{`, `"resources":{},"resources":{`},
		"ID を持たない種類が null":                    {`"vpc-endpoint":[]`, `"vpc-endpoint":null`},
		"ID を持たない種類の key が別の名前":               {`"vpc-endpoint":[]`, `"vpc-endpoints":[]`},
		"ID を持たない種類が無い":                       {`,"vpc-endpoint":[]`, ``},
	} {
		t.Run(name+"記録は replica.ErrRecord", func(t *testing.T) {
			t.Parallel()

			raw := toJSON(t, networkRecord())
			require.Equal(t, 1, strings.Count(raw, c.old), c.old)

			_, found, err := read(strings.Replace(raw, c.old, c.new, 1))
			require.ErrorIs(t, err, replica.ErrRecord)
			assert.False(t, found)
		})
	}
}

func TestRecordFromOutputs_idKinds(t *testing.T) {
	t.Parallel()

	d := networkDecl(t)

	t.Run("id_outputs の順の ID と、ID を持たない種類の空の配列を持つ記録を組む", func(t *testing.T) {
		t.Parallel()

		rec, err := replica.RecordFromOutputs([]byte(toJSON(t, networkOutputs(t))), networkRun, d)
		require.NoError(t, err)
		assert.Equal(t, networkRecord(), rec)
		assert.NotNil(t, rec.Resources["vpc-endpoint"])
		assert.Contains(t, toJSON(t, rec), `"vpc-endpoint":[]`)
	})

	t.Run("ID が辞書順でなくても、id_outputs の順のまま記録し、並べ替えない", func(t *testing.T) {
		t.Parallel()

		out := networkOutputs(t)
		out["subnet_a_id"], out["subnet_c_id"] = map[string]any{"value": netSubnetC}, map[string]any{"value": netSubnetA}
		out["app_security_group_id"], out["endpoint_security_group_id"] = map[string]any{"value": netEndSG}, map[string]any{"value": netAppSG}

		rec, err := replica.RecordFromOutputs([]byte(toJSON(t, out)), networkRun, d)
		require.NoError(t, err)
		assert.Equal(t, []string{netSubnetC, netSubnetA}, rec.Resources["subnet"])
		assert.Equal(t, []string{netSubnetC, netSubnetA}, rec.IDs("subnet"))
		assert.Equal(t, []string{netEndSG, netAppSG}, rec.Resources["security-group"])
		assert.Contains(t, toJSON(t, rec), `"subnet":["`+netSubnetC+`","`+netSubnetA+`"]`)
	})

	for name, edit := range map[string]func(out map[string]any){
		"ID の output が無い":        func(out map[string]any) { delete(out, "subnet_c_id") },
		"ID の output が文字列でない":    func(out map[string]any) { out["vpc_id"] = map[string]any{"value": []string{netVPC}} },
		"ID の output が空":         func(out map[string]any) { out["vpc_id"] = map[string]any{"value": ""} },
		"ID の output が ID の形でない": func(out map[string]any) { out["vpc_id"] = map[string]any{"value": "arn:aws:ec2:x"} },
		"2つの output が同じ ID":      func(out map[string]any) { out["subnet_c_id"] = map[string]any{"value": netSubnetA} },
		"別の種類の ID":               func(out map[string]any) { out["route_table_id"] = map[string]any{"value": netVPC} },
	} {
		t.Run(name+"なら replica.ErrOutputs", func(t *testing.T) {
			t.Parallel()

			out := networkOutputs(t)
			edit(out)

			_, err := replica.RecordFromOutputs([]byte(toJSON(t, out)), networkRun, d)
			require.ErrorIs(t, err, replica.ErrOutputs)
		})
	}
}
