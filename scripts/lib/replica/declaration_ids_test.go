package replica

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func networkWith(t *testing.T, old, replacement string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(networkJSON, old), old)

	return strings.Replace(networkJSON, old, replacement, 1)
}

func TestReadDeclaration_idKinds(t *testing.T) {
	t.Parallel()

	t.Run("ID で見分ける種類の宣言を読む", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, networkJSON)
		require.NoError(t, err)
		assert.Equal(t, []string{"subnet_a_id", "subnet_c_id"}, d.Kinds["subnet"].IDOutputs)
		assert.Equal(t, 2, d.Kinds["vpc-endpoint"].Count)
		assert.Equal(t, []string{"vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "sns-topic"}, d.DeclaredKinds())
	})

	for name, c := range map[string]struct{ old, new, reason string }{
		"ID の種類に空の names":           {`"vpc":{"id_outputs":["vpc_id"],`, `"vpc":{"id_outputs":["vpc_id"],"names":[],`, "kinds の vpc に、この種類が持たない欄 names"},
		"ID の種類に null の keys":       {`"vpc":{"id_outputs":["vpc_id"],`, `"vpc":{"id_outputs":["vpc_id"],"keys":null,`, "kinds の vpc に、この種類が持たない欄 keys"},
		"ID の種類に 0 の count":         {`"vpc":{"id_outputs":["vpc_id"],`, `"vpc":{"id_outputs":["vpc_id"],"count":0,`, "kinds の vpc に、この種類が持たない欄 count"},
		"ID の種類に空の names_output":    {`"vpc":{"id_outputs":["vpc_id"],`, `"vpc":{"id_outputs":["vpc_id"],"names_output":"",`, "kinds の vpc に、この種類が持たない欄 names_output"},
		"ID の種類の id_outputs が無い":    {`"route-table":{"id_outputs":["route_table_id"],`, `"route-table":{`, "id_outputs"},
		"ID の種類の id_outputs が空":     {`"id_outputs":["route_table_id"]`, `"id_outputs":[]`, "id_outputs"},
		"ID の種類の id_outputs が null": {`"id_outputs":["route_table_id"]`, `"id_outputs":null`, "id_outputs"},
		"所属の種類に空の id_outputs":       {`"vpc-endpoint":{"count":2,`, `"vpc-endpoint":{"count":2,"id_outputs":[],`, "kinds の vpc-endpoint に、この種類が持たない欄 id_outputs"},
		"所属の種類の count が無い":          {`"vpc-endpoint":{"count":2,`, `"vpc-endpoint":{`, "count"},
		"所属の種類の count が null":       {`"count":2`, `"count":null`, "count"},
		"名前の種類に空の id_outputs":       {`"sns-topic":{`, `"sns-topic":{"id_outputs":[],`, "kinds の sns-topic に、この種類が持たない欄 id_outputs"},
		"名前の種類に 0 の count":          {`"sns-topic":{`, `"sns-topic":{"count":0,`, "kinds の sns-topic に、この種類が持たない欄 count"},
		"名前の種類に null の keys":        {`"sns-topic":{`, `"sns-topic":{"keys":null,`, "kinds の sns-topic に、この種類が持たない欄 keys"},
		"名前の種類の names_output が null": {
			`"sns-topic":{`, `"sns-topic":{"names_output":null,`, "kinds の sns-topic の names_output が null",
		},
		"delete が null": {`"vpc-endpoint":{"count":2,"delete":"none"}`, `"vpc-endpoint":{"count":2,"delete":null}`, "delete"},
		"所属の種類の count の重なり（後ろが小さい）":  {`"count":2`, `"count":2,"count":1`, "同じ key が2回"},
		"所属の種類の count の重なり（前が null）": {`"count":2`, `"count":null,"count":1`, "同じ key が2回"},
		"所属の種類の count の、同じ値の重なり":     {`"count":2`, `"count":2,"count":2`, "同じ key が2回"},
		"ID の種類の id_outputs の重なり":    {`"id_outputs":["route_table_id"]`, `"id_outputs":["x"],"id_outputs":["route_table_id"]`, "同じ key が2回"},
	} {
		t.Run(name+"は誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, networkWith(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}

	for name, c := range map[string]struct{ old, new string }{
		"鍵に空の names":      {`"kms-key": {"keys": [`, `"kms-key": {"names": [], "keys": [`},
		"鍵に空の id_outputs": {`"kms-key": {"keys": [`, `"kms-key": {"id_outputs": [], "keys": [`},
		"鍵に 0 の count":    {`"kms-key": {"keys": [`, `"kms-key": {"count": 0, "keys": [`},
		"名前の種類に null の keys（state-backend の Bucket）": {`"s3-bucket": {"names": [`, `"s3-bucket": {"keys": null, "names": [`},
		"名前の種類に空の keys（state-backend の Bucket）":      {`"s3-bucket": {"names": [`, `"s3-bucket": {"keys": [], "names": [`},
	} {
		t.Run(name+"は、種類が持たない欄として誤り", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, replaced(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, "この種類が持たない欄")
		})
	}
}

func Test_invalidKindKeys(t *testing.T) {
	t.Parallel()

	t.Run("見分け方ごとの欄だけを書いた宣言は空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, invalidKindKeys([]byte(networkJSON)))
		assert.Empty(t, invalidKindKeys([]byte(validJSON)))
	})

	t.Run("names_output は、名前で見分ける種類では省ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, invalidKindKeys([]byte(`{"kinds":{"s3-bucket":{"names":[],"delete":"x"}}}`)))
		assert.Empty(t, invalidKindKeys([]byte(`{"kinds":{"s3-bucket":{"names":[],"names_output":"x","delete":"x"}}}`)))
	})

	for name, c := range map[string]struct{ raw, reason string }{
		"JSON でない":       {`{`, "kinds"},
		"kinds が配列":      {`{"kinds":[]}`, "kinds"},
		"種類が object でない": {`{"kinds":{"vpc":1}}`, "kinds"},
		"持たない欄（値は空の配列）":  {`{"kinds":{"vpc":{"id_outputs":["a"],"keys":[]}}}`, "kinds の vpc に、この種類が持たない欄 keys が在ります（空でも書けません）"},
		"持たない欄（値は 0）":    {`{"kinds":{"subnet":{"id_outputs":["a"],"count":0}}}`, "kinds の subnet に、この種類が持たない欄 count が在ります（空でも書けません）"},
		"持たない欄（値は null）": {`{"kinds":{"vpc-endpoint":{"count":1,"names":null}}}`, "kinds の vpc-endpoint に、この種類が持たない欄 names が在ります（空でも書けません）"},
		"要る欄が null":      {`{"kinds":{"vpc-endpoint":{"count": null }}}`, "kinds の vpc-endpoint の count が null です"},
		"要る欄が無い":         {`{"kinds":{"kms-key":{"delete":"none"}}}`, "kinds の kms-key に keys がありません"},
		"表に無い種類の欄":       {`{"kinds":{"x":{"names":[]}}}`, "kinds の x に、この種類が持たない欄 names が在ります（空でも書けません）"},
	} {
		t.Run(name+"は、その理由で誤り", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.reason, invalidKindKeys([]byte(c.raw)))
		})
	}
}

func TestKindDecl_invalid_idKinds(t *testing.T) {
	t.Parallel()

	vpc, _ := LookupKind("vpc")
	endpoint, _ := LookupKind("vpc-endpoint")
	key, _ := LookupKind("kms-key")
	topic, _ := LookupKind("sns-topic")

	outputs := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "o" + strings.Repeat("a", i)
		}

		return out
	}

	const (
		byTaggedID   = "id_outputs（1 から 99。names・keys・count は書けません）"
		byMembership = "count（1 から 99。names・keys・id_outputs は書けません）"
	)

	t.Run("記録の ID で見分ける種類は、id_outputs の output を宣言の順に返す", func(t *testing.T) {
		t.Parallel()

		got, reason := KindDecl{IDOutputs: []string{"b_id", "a_id"}}.invalid(vpc)

		assert.Empty(t, reason)
		assert.Equal(t, []string{"b_id", "a_id"}, got)
	})

	t.Run("所属で見分ける種類は、output を持たない", func(t *testing.T) {
		t.Parallel()

		got, reason := KindDecl{Count: 5}.invalid(endpoint)

		assert.Empty(t, reason)
		assert.Empty(t, got)
	})

	t.Run("id_outputs は 1 件と 99 件を受ける", func(t *testing.T) {
		t.Parallel()

		for _, n := range []int{1, 99} {
			_, reason := KindDecl{IDOutputs: outputs(n)}.invalid(vpc)
			assert.Empty(t, reason, n)
		}
	})

	t.Run("count は 1 と 99 を受ける", func(t *testing.T) {
		t.Parallel()

		for _, n := range []int{1, 99} {
			_, reason := KindDecl{Count: n}.invalid(endpoint)
			assert.Empty(t, reason, n)
		}
	})

	for name, c := range map[string]struct {
		kind   Kind
		decl   KindDecl
		reason string
	}{
		"id_outputs が 0 件":       {vpc, KindDecl{}, byTaggedID},
		"id_outputs が 100 件":     {vpc, KindDecl{IDOutputs: outputs(100)}, byTaggedID},
		"id_outputs の名前が形の外":     {vpc, KindDecl{IDOutputs: []string{"VpcId"}}, "id_outputs の output の名前"},
		"id_outputs の名前が空":       {vpc, KindDecl{IDOutputs: []string{""}}, "id_outputs の output の名前"},
		"ID の種類に names":          {vpc, KindDecl{IDOutputs: []string{"a"}, Names: []Name{{Name: "sandbox-a", Output: "a_name"}}}, byTaggedID},
		"ID の種類に names_output":   {vpc, KindDecl{IDOutputs: []string{"a"}, NamesOutput: "all"}, byTaggedID},
		"ID の種類に keys":           {vpc, KindDecl{IDOutputs: []string{"a"}, Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}, byTaggedID},
		"ID の種類に count":          {vpc, KindDecl{IDOutputs: []string{"a"}, Count: 1}, byTaggedID},
		"count が 0":              {endpoint, KindDecl{}, byMembership},
		"count が 100":            {endpoint, KindDecl{Count: 100}, byMembership},
		"count が負":               {endpoint, KindDecl{Count: -1}, byMembership},
		"所属の種類に id_outputs":      {endpoint, KindDecl{Count: 1, IDOutputs: []string{"a"}}, byMembership},
		"所属の種類に names":           {endpoint, KindDecl{Count: 1, Names: []Name{{Name: "sandbox-a", Output: "a_name"}}}, byMembership},
		"所属の種類に names_output":    {endpoint, KindDecl{Count: 1, NamesOutput: "all"}, byMembership},
		"所属の種類に keys":            {endpoint, KindDecl{Count: 1, Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}}, byMembership},
		"鍵に id_outputs":          {key, KindDecl{Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}, IDOutputs: []string{"a"}}, "keys（1 から 99。names は書けません）"},
		"鍵に count":               {key, KindDecl{Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id"}}, Count: 1}, "keys（1 から 99。names は書けません）"},
		"名前で見分ける種類に id_outputs":  {topic, KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, IDOutputs: []string{"a"}}, "names（1 から 99。keys は書けません）"},
		"名前で見分ける種類に count":       {topic, KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, Count: 1}, "names（1 から 99。keys は書けません）"},
		"名前で見分ける種類の names が 0 件": {topic, KindDecl{}, "names（1 から 99。keys は書けません）"},
	} {
		t.Run(name+"は、その理由で誤り", func(t *testing.T) {
			t.Parallel()

			_, reason := c.decl.invalid(c.kind)
			assert.Equal(t, c.reason, reason)
		})
	}
}

func TestDeclaration_invalid_idKinds(t *testing.T) {
	t.Parallel()

	network := func(t *testing.T) Declaration {
		t.Helper()

		d, err := read(t, networkJSON)
		require.NoError(t, err)

		return d
	}

	for _, kind := range []string{"subnet", "route-table", "security-group", "vpc-endpoint"} {
		t.Run(kind+" は、vpc の宣言が無ければ誤り", func(t *testing.T) {
			t.Parallel()

			d := network(t)
			for name := range d.Kinds {
				if name != kind {
					delete(d.Kinds, name)
				}
			}

			assert.Equal(t, "kinds の "+kind+" は、vpc の宣言が要ります", d.invalid())

			vpc := network(t).Kinds["vpc"]
			d.Kinds["vpc"] = vpc
			assert.Empty(t, d.invalid())
		})
	}

	t.Run("vpc と topic は、それだけで宣言できる", func(t *testing.T) {
		t.Parallel()

		for _, kind := range []string{"vpc", "sns-topic"} {
			d := network(t)
			for name := range d.Kinds {
				if name != kind {
					delete(d.Kinds, name)
				}
			}

			assert.Empty(t, d.invalid(), kind)
		}
	})

	for name, c := range map[string]struct{ old, new string }{
		"種類の中":          {`["subnet_a_id","subnet_c_id"]`, `["subnet_a_id","subnet_a_id"]`},
		"別の ID の種類":     {`["route_table_id"]`, `["vpc_id"]`},
		"名前の種類の output": {`["route_table_id"]`, `["notify_topic_name"]`},
		"region":        {`["route_table_id"]`, `["region"]`},
	} {
		t.Run("id_outputs の名前は、ほかの output と重なれない: "+name, func(t *testing.T) {
			t.Parallel()

			_, err := read(t, networkWith(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, "kinds の output の名前が重なっています")
		})
	}

	for _, name := range []string{"sandbox/notify", "sandbox_notify", "sandbox-notify.fifo", "Sandbox-notify", "-notify", "/notify", "sandbox-{account-region}"} {
		t.Run("sns-topic の name は "+name+" を受けない", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, networkWith(t, `{"name":"sandbox-notify",`, `{"name":"`+name+`",`))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, "kinds の sns-topic の names の name")
		})
	}

	for _, name := range []string{"sandbox-notify", "0", "a-1-b"} {
		t.Run("sns-topic の name は "+name+" を受ける", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, networkWith(t, `{"name":"sandbox-notify",`, `{"name":"`+name+`",`))
			require.NoError(t, err)
		})
	}

	t.Run("名前に / を持てる種類の name の形は変わらない（/ を受け、_ と . を受けない）", func(t *testing.T) {
		t.Parallel()

		for _, k := range Kinds() {
			if k.Identity != ByName || k.name == flatNamePattern {
				continue
			}

			decl := func(name string) KindDecl {
				return KindDecl{Names: []Name{{Name: name, Output: "a_name"}}, Delete: DeleteNone}
			}

			for _, name := range []string{"sandbox/a", "a/b/c", "sandbox-a", "0"} {
				_, reason := decl(name).invalid(k)
				assert.Empty(t, reason, k.Name+" "+name)
			}

			for _, name := range []string{"sandbox_a", "sandbox.fifo", "/a", "A"} {
				_, reason := decl(name).invalid(k)
				assert.Equal(t, "names の name", reason, k.Name+" "+name)
			}
		}
	})

	for _, kind := range []string{"vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "sns-topic"} {
		t.Run(kind+" は、residue に書けず、消し方は none だけ", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, networkWith(t, `"residue":[]`, `"residue":[{"kind":"`+kind+`","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}]`))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, "residue の kind")

			d := network(t)
			kd := d.Kinds[kind]
			kd.Delete = DeleteNuke
			d.Kinds[kind] = kd
			assert.Equal(t, "kinds の "+kind+" の delete", d.invalid())
		})
	}

	t.Run("ID で見分ける種類は、消す種類と一緒に宣言できない", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		d.Kinds["vpc"] = KindDecl{IDOutputs: []string{"vpc_id"}, Delete: DeleteNone}

		assert.Equal(t, "kinds の vpc を宣言する usecase は、どの種類の delete も none にします", d.invalid())
	})
}

func TestDeclaration_Recorded(t *testing.T) {
	t.Parallel()

	d, err := read(t, networkJSON)
	require.NoError(t, err)

	for kind, want := range map[string][2]int{
		"vpc": {1, 1}, "subnet": {2, 2}, "route-table": {1, 1}, "security-group": {2, 2}, "sns-topic": {1, 1},
		"vpc-endpoint": {2, 0}, "kms-key": {0, 0},
	} {
		assert.Equal(t, want[0], d.Count(kind), kind+" の期待の数")
		assert.Equal(t, want[1], d.Recorded(kind), kind+" の記録の数")
	}

	state := valid(t)

	for _, kind := range state.DeclaredKinds() {
		assert.Equal(t, state.Count(kind), state.Recorded(kind), kind)
	}

	assert.Equal(t, 2, state.Recorded("kms-key"))
}

func TestDeclaration_Outputs_idKinds(t *testing.T) {
	t.Parallel()

	d, err := read(t, networkJSON)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"app_security_group_id", "endpoint_security_group_id", "notify_topic_name", "region", "route_table_id", "subnet_a_id", "subnet_c_id", "vpc_id",
	}, d.Outputs())
}
