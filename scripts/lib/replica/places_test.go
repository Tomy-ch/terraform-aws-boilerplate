package replica

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 同じ種類を run の region と us-east-1 に置き、置き場の決まった種類と、親の名前で見分ける種類を持つ、テストの宣言。
const spreadJSON = `{"usecase":"ops-notification","name_prefix":"iton","project_max_length":13,"fixture_vars":["permissions_boundary_arn"],
"kinds":{
"sns-topic":{"names":[{"name":"sandbox-ops-notification","output":"topic_name"},
{"name":"sandbox-ops-notification-us-east-1","output":"east_topic_name","region":"us-east-1"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"key_arn","id_output":"key_id"},{"arn_output":"east_key_arn","id_output":"east_key_id","region":"us-east-1"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-ops-notification","output":"alias_name"},
{"name":"sandbox-ops-notification-us-east-1","output":"east_alias_name","region":"us-east-1"}],"delete":"none"},
"iam-role":{"names":[{"name":"sandbox-ops-heartbeat","output":"heartbeat_role_name"},{"name":"sandbox-ops-chat","output":"chat_role_name"}],"delete":"none"},
"iam-policy":{"names":[{"name":"sandbox-ops-chat-read","output":"chat_policy_name"}],"delete":"none"},
"scheduler-schedule-group":{"names":[{"name":"sandbox-ops-heartbeat","output":"group_name"},
{"name":"sandbox-ops-us-east-1","output":"east_group_name","region":"us-east-1"}],"delete":"none"},
"scheduler-schedule":{"names":[{"name":"sandbox-ops-heartbeat","output":"schedule_name"},
{"name":"sandbox-ops-us-east-1","output":"east_schedule_name","region":"us-east-1"}],"delete":"none"},
"chatbot-slack-channel":{"names":[{"name":"sandbox-ops-chat","output":"chat_name"}],"delete":"none"},
"sns-subscription":{"count":1,"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["subscribed"],"destroy":["clean"]}`

const (
	spreadRun = "iton1a2b3c4d1"
	tokyo     = "ap-northeast-1"
	oregon    = "us-west-2"
	spreadKey = "11111111-1111-4111-8111-111111111111"
	eastKey   = "22222222-2222-4222-8222-222222222222"
)

func spreadWith(t *testing.T, old, replacement string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(spreadJSON, old), old)

	return strings.Replace(spreadJSON, old, replacement, 1)
}

func spreadDecl(t *testing.T) Declaration {
	t.Helper()

	d, err := read(t, spreadJSON)
	require.NoError(t, err)

	return d
}

// spreadRecord は、spreadJSON の宣言の順の記録。run の region は tokyo。
func spreadRecord() Record {
	p := spreadRun + "-sandbox-ops-"
	keyARN, eastARN := "arn:aws:kms:"+tokyo+":111111111111:key/"+spreadKey, "arn:aws:kms:"+ExtraRegion+":111111111111:key/"+eastKey

	return Record{
		Project: spreadRun, Region: tokyo,
		Resources: map[string][]string{
			"sns-topic": {p + "notification", p + "notification-us-east-1"},
			"kms-key":   {keyARN, eastARN},
			"kms-alias": {"alias/" + p + "notification", "alias/" + p + "notification-us-east-1"},
			"iam-role":  {p + "heartbeat", p + "chat"}, "iam-policy": {p + "chat-read"},
			"scheduler-schedule-group": {p + "heartbeat", p + "us-east-1"}, "scheduler-schedule": {p + "heartbeat", p + "us-east-1"},
			"chatbot-slack-channel": {p + "chat"}, "sns-subscription": {},
		},
		Outputs: map[string]string{
			"topic_name": p + "notification", "east_topic_name": p + "notification-us-east-1",
			"key_arn": keyARN, "key_id": spreadKey, "east_key_arn": eastARN, "east_key_id": eastKey,
			"alias_name": "alias/" + p + "notification", "east_alias_name": "alias/" + p + "notification-us-east-1",
			"heartbeat_role_name": p + "heartbeat", "chat_role_name": p + "chat", "chat_policy_name": p + "chat-read",
			"group_name": p + "heartbeat", "east_group_name": p + "us-east-1", "schedule_name": p + "heartbeat", "east_schedule_name": p + "us-east-1",
			"chat_name": p + "chat",
		},
	}
}

func spreadOutputs(t *testing.T, rec Record) []byte {
	t.Helper()

	out := map[string]any{"region": map[string]any{"value": rec.Region}}
	for name, value := range rec.Outputs {
		out[name] = map[string]any{"value": value}
	}

	raw, err := json.Marshal(out)
	require.NoError(t, err)

	return raw
}

func TestReadDeclaration_region(t *testing.T) {
	t.Parallel()

	t.Run("要素の region と、置き場の決まった種類と、親の名前で見分ける種類の宣言を読む", func(t *testing.T) {
		t.Parallel()

		d := spreadDecl(t)
		assert.Equal(t, ExtraRegion, d.Kinds["sns-topic"].Names[1].Region)
		assert.Empty(t, d.Kinds["sns-topic"].Names[0].Region)
		assert.Equal(t, ExtraRegion, d.Kinds["kms-key"].Keys[1].Region)
		assert.Equal(t, 1, d.Kinds["sns-subscription"].Count)
	})

	const (
		eastTopic = `"output":"east_topic_name","region":"us-east-1"`
		eastKeyIn = `"id_output":"east_key_id","region":"us-east-1"`
	)

	for name, c := range map[string]struct{ old, new, reason string }{
		"names の region が別の region":       {eastTopic, `"output":"east_topic_name","region":"us-west-2"`, "kinds の sns-topic の names の region"},
		"names の region が run の region":   {eastTopic, `"output":"east_topic_name","region":"ap-northeast-1"`, "kinds の sns-topic の names の region"},
		"names の region が空文字":             {eastTopic, `"output":"east_topic_name","region":""`, "kinds の sns-topic の names の region"},
		"names の region が null":           {eastTopic, `"output":"east_topic_name","region":null`, "kinds の sns-topic の names の region"},
		"names の region が数":               {eastTopic, `"output":"east_topic_name","region":1`, ""},
		"names の region の key が大文字で null": {eastTopic, `"output":"east_topic_name","REGION":null`, "kinds の sns-topic の names の region"},
		"keys の region が別の region":        {eastKeyIn, `"id_output":"east_key_id","region":"eu-west-1"`, "kinds の kms-key の keys の region"},
		"keys の region が空文字":              {eastKeyIn, `"id_output":"east_key_id","region":""`, "kinds の kms-key の keys の region"},
		"keys の region が null":            {eastKeyIn, `"id_output":"east_key_id","region":null`, "kinds の kms-key の keys の region"},
		"region を書けない種類（IAM の role）の region": {
			`"output":"chat_role_name"`, `"output":"chat_role_name","region":"us-east-1"`, "kinds の iam-role の names の region",
		},
		"置き場の決まった種類の region": {`"output":"chat_name"`, `"output":"chat_name","region":"us-east-1"`, "kinds の chatbot-slack-channel の names の region"},
		"alias と同じ region の鍵が無い": {
			`,{"arn_output":"east_key_arn","id_output":"east_key_id","region":"us-east-1"}`, ``, "同じ region の kms-key の宣言が要ります",
		},
		"run の region の alias と同じ region の鍵が無い": {
			`{"arn_output":"key_arn","id_output":"key_id"},`, ``, "kinds の kms-alias の sandbox-ops-notification と同じ region の kms-key",
		},
		"親の種類の宣言が無い": {
			`"sns-topic":{"names":[{"name":"sandbox-ops-notification","output":"topic_name"},
{"name":"sandbox-ops-notification-us-east-1","output":"east_topic_name","region":"us-east-1"}],"delete":"none"},`, ``,
			"kinds の sns-subscription は、sns-topic の宣言が要ります",
		},
		"親の名前で見分ける種類に names":        {`"sns-subscription":{"count":1,`, `"sns-subscription":{"count":1,"names":[],`, "kinds の sns-subscription に、この種類が持たない欄 names"},
		"親の名前で見分ける種類の count が無い":    {`"sns-subscription":{"count":1,`, `"sns-subscription":{`, "kinds の sns-subscription の count"},
		"親の名前で見分ける種類の count が 0":    {`"sns-subscription":{"count":1,`, `"sns-subscription":{"count":0,`, "kinds の sns-subscription の count"},
		"親の名前で見分ける種類の count が 100":  {`"sns-subscription":{"count":1,`, `"sns-subscription":{"count":100,`, "kinds の sns-subscription の count"},
		"親の名前で見分ける種類の消し方が none でない": {`"sns-subscription":{"count":1,"delete":"none"}`, `"sns-subscription":{"count":1,"delete":"nuke"}`, "kinds の sns-subscription の delete"},
	} {
		t.Run(name+"は読めない宣言", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, spreadWith(t, c.old, c.new))
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, c.reason)
		})
	}

	// 掃除の道は、置き場が run の region の1つである前提で組まれている。
	const deleting = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":[],
"kinds":{"kms-key":{"keys":[{"arn_output":"a_arn","id_output":"a_id"}KEY],"delete":"schedule"},
"kms-alias":{"names":[{"name":"sandbox-a","output":"a_alias"}],"delete":"nuke"}EXTRA},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],"probes":["p"],"destroy":["clean"]}`

	fill := func(key, extra string) string {
		return strings.Replace(strings.Replace(deleting, "KEY", key, 1), "EXTRA", extra, 1)
	}

	t.Run("消す種類だけで、run の region だけに置く宣言は読める（対照）", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, fill("", ""))
		require.NoError(t, err)
	})

	for name, raw := range map[string]string{
		"region を書いた要素": fill(`,{"arn_output":"b_arn","id_output":"b_id","region":"us-east-1"}`, ""),
		"置き場の決まった種類":    fill("", `,"chatbot-slack-channel":{"names":[{"name":"sandbox-chat","output":"chat_name"}],"delete":"none"}`),
	} {
		t.Run(name+"を持つ宣言は、消す種類を持てない", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, raw)
			require.ErrorIs(t, err, ErrDeclaration)
			assert.ErrorContains(t, err, "run の region のほかに資源を置く usecase")
		})
	}

	t.Run("names_output と region は、同じ種類に書けない", func(t *testing.T) {
		t.Parallel()

		_, reason := KindDecl{
			NamesOutput: "all_names", Names: []Name{{Name: "sandbox-a"}, {Name: "sandbox-b", Region: ExtraRegion}}, Delete: DeleteNone,
		}.invalid(mustKind(t, "sns-topic"))
		assert.Equal(t, "names の region（names_output と一緒には書けません）", reason)
	})
}

func mustKind(t *testing.T, name string) Kind {
	t.Helper()

	k, ok := LookupKind(name)
	require.True(t, ok, name)

	return k
}

func Test_invalidElementRegions(t *testing.T) {
	t.Parallel()

	t.Run("region の欄が無いか us-east-1 なら空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, invalidElementRegions([]byte(spreadJSON)))
		assert.Empty(t, invalidElementRegions([]byte(networkJSON)))
	})

	t.Run("names か keys の要素の region が us-east-1 でなければ、種類と欄を名指す", func(t *testing.T) {
		t.Parallel()

		assert.Contains(t, invalidElementRegions([]byte(`{"kinds":{"b":{"names":[{"region":""}]},"a":{"keys":[{"region":"x"}]}}}`)), "kinds の a の keys の region")
		assert.Contains(t, invalidElementRegions([]byte(`{"kinds":{"b":{"names":[{"region":null}]}}}`)), "kinds の b の names の region")
	})

	t.Run("kinds を読めなければ理由を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "kinds", invalidElementRegions([]byte(`{"kinds":[]}`)))
	})
}

func Test_validElementRegions(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		want bool
	}{
		"欄が無い種類（空）":       {``, true},
		"region を持たない要素":  {`[{"name":"a"}]`, true},
		"us-east-1":       {`[{"name":"a"},{"name":"b","region":"us-east-1"}]`, true},
		"大文字の key":        {`[{"name":"b","Region":"us-east-1"}]`, true},
		"別の region":       {`[{"name":"b","region":"us-west-2"}]`, false},
		"空文字":             {`[{"name":"b","region":""}]`, false},
		"null":            {`[{"name":"b","region":null}]`, false},
		"大文字の key の null": {`[{"name":"b","REGION":null}]`, false},
		"数":               {`[{"name":"b","region":1}]`, false},
		"配列でない":           {`{"name":"b"}`, false},
		"要素が object でない":  {`["a"]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, validElementRegions(json.RawMessage(c.raw)))
		})
	}
}

func Test_validRegion(t *testing.T) {
	t.Parallel()

	t.Run("空（run の region）は、どの種類も書ける", func(t *testing.T) {
		t.Parallel()

		for _, k := range Kinds() {
			assert.True(t, validRegion(k, ""), k.Name)
		}
	})

	t.Run("us-east-1 を書けるのは、region ごとに置く種類だけ", func(t *testing.T) {
		t.Parallel()

		var writable []string

		for _, k := range Kinds() {
			if validRegion(k, ExtraRegion) {
				writable = append(writable, k.Name)
			}

			assert.False(t, validRegion(k, oregon), k.Name)
			assert.False(t, validRegion(k, tokyo), k.Name)
		}

		assert.Equal(t, []string{"kms-key", "kms-alias", "sns-topic", "scheduler-schedule-group", "scheduler-schedule", "config-recorder", "config-delivery-channel"}, writable)
	})

	t.Run("置き場の決まった種類は、region ごとに置く印が在っても書けない", func(t *testing.T) {
		t.Parallel()

		assert.False(t, validRegion(Kind{PerRegion: true, Place: oregon}, ExtraRegion))
	})
}

func Test_place(t *testing.T) {
	t.Parallel()

	assert.Equal(t, tokyo, place("", tokyo), "欄の無い要素は run の region")
	assert.Equal(t, ExtraRegion, place(ExtraRegion, tokyo))
}

func TestDeclaration_spread(t *testing.T) {
	t.Parallel()

	t.Run("region を書いた要素も、置き場の決まった種類も無ければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, valid(t).spread())

		network, err := read(t, networkJSON)
		require.NoError(t, err)
		assert.False(t, network.spread())
	})

	t.Run("names の region・keys の region・置き場の決まった種類のどれか1つで true", func(t *testing.T) {
		t.Parallel()

		topic, key, chat := KindDecl{Names: []Name{{Name: "a", Region: ExtraRegion}}}, KindDecl{Keys: []KeyOutputs{{Region: ExtraRegion}}}, KindDecl{Names: []Name{{Name: "a"}}}

		assert.True(t, Declaration{Kinds: map[string]KindDecl{"sns-topic": topic}}.spread())
		assert.True(t, Declaration{Kinds: map[string]KindDecl{"kms-key": key}}.spread())
		assert.True(t, Declaration{Kinds: map[string]KindDecl{"chatbot-slack-channel": chat}}.spread())
		assert.False(t, Declaration{Kinds: map[string]KindDecl{"sns-topic": chat}}.spread())
	})
}

func TestDeclaration_Places(t *testing.T) {
	t.Parallel()

	t.Run("run の region を先頭に、要素の region と、種類の置き場を、重なりなしで返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{tokyo, ExtraRegion, oregon}, spreadDecl(t).Places(tokyo))
	})

	t.Run("run の region が us-east-1 なら、region を書いた要素と書かない要素は同じ置き場", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{ExtraRegion, oregon}, spreadDecl(t).Places(ExtraRegion))
	})

	t.Run("run の region が、種類の置き場と同じなら、その置き場が先頭", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{oregon, ExtraRegion}, spreadDecl(t).Places(oregon))
	})

	t.Run("region を書かない宣言（名前・鍵・ID・所属）は、run の region だけ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{tokyo}, valid(t).Places(tokyo))

		network, err := read(t, networkJSON)
		require.NoError(t, err)
		assert.Equal(t, []string{tokyo}, network.Places(tokyo))
	})

	t.Run("run の region に落ちる資源が無ければ、run の region を返さない", func(t *testing.T) {
		t.Parallel()

		d := Declaration{Kinds: map[string]KindDecl{
			"sns-topic": {Names: []Name{{Name: "a", Region: ExtraRegion}}}, "sns-subscription": {Count: 1}, "chatbot-slack-channel": {Names: []Name{{Name: "c"}}},
		}}
		assert.Equal(t, []string{ExtraRegion, oregon}, d.Places(tokyo))
	})
}

func TestDeclaration_At(t *testing.T) {
	t.Parallel()

	elements := func(d Declaration) int {
		n := 0
		for kind := range d.Kinds {
			n += d.Recorded(kind)
		}

		return n
	}

	t.Run("どの要素も、ちょうど1つの置き場に落ちる（宣言の字面から数えた要素の数と、置き場ごとの和が同じ）", func(t *testing.T) {
		t.Parallel()

		want := strings.Count(spreadJSON, `{"name":`) + strings.Count(spreadJSON, `{"arn_output":`)
		require.Equal(t, 14, want)

		for _, run := range []string{tokyo, ExtraRegion, oregon, "eu-west-1"} {
			d := spreadDecl(t)
			sum := 0

			for _, at := range d.Places(run) {
				sum += elements(d.At(at, run))
			}

			assert.Equal(t, want, sum, run)
		}
	})

	t.Run("run の region には、region を書かない要素と、region を持たない種類が落ちる", func(t *testing.T) {
		t.Parallel()

		v := spreadDecl(t).At(tokyo, tokyo)
		assert.Equal(t, []string{"kms-key", "kms-alias", "iam-role", "sns-topic", "iam-policy", "scheduler-schedule-group", "scheduler-schedule", "sns-subscription"}, v.DeclaredKinds())
		assert.Equal(t, []string{"sandbox-ops-notification"}, v.Suffixes("sns-topic"))
		assert.Equal(t, []KeyOutputs{{ARNOutput: "key_arn", IDOutput: "key_id"}}, v.Kinds["kms-key"].Keys)
		assert.Equal(t, 2, v.Count("iam-role"))
		assert.Equal(t, 1, v.Count("sns-subscription"), "親の1つあたり 1 × この置き場の親 1")
		assert.Len(t, v.Residue, 1)
	})

	t.Run("us-east-1 には、region を書いた要素だけが落ち、global の種類と置き場の決まった種類は落ちない", func(t *testing.T) {
		t.Parallel()

		v := spreadDecl(t).At(ExtraRegion, tokyo)
		assert.Equal(t, []string{"kms-key", "kms-alias", "sns-topic", "scheduler-schedule-group", "scheduler-schedule", "sns-subscription"}, v.DeclaredKinds())
		assert.Equal(t, []string{"sandbox-ops-notification-us-east-1"}, v.Suffixes("sns-topic"))
		assert.Equal(t, []string{"sandbox-ops-us-east-1"}, v.Suffixes("scheduler-schedule"))
		assert.Equal(t, 1, v.Count("kms-key"))
		assert.Equal(t, 1, v.Count("sns-subscription"))
		assert.Len(t, v.Residue, 1, "鍵を持つ置き場は、期待残存を持つ")
	})

	t.Run("置き場の決まった種類は、その置き場にだけ落ち、鍵の無い置き場は期待残存を持たない", func(t *testing.T) {
		t.Parallel()

		v := spreadDecl(t).At(oregon, tokyo)
		assert.Equal(t, []string{"chatbot-slack-channel"}, v.DeclaredKinds())
		assert.Empty(t, v.Residue)
	})

	t.Run("run の region が us-east-1 なら、2つの region の要素が1つの置き場に落ちる", func(t *testing.T) {
		t.Parallel()

		v := spreadDecl(t).At(ExtraRegion, ExtraRegion)
		assert.Equal(t, []string{"sandbox-ops-notification", "sandbox-ops-notification-us-east-1"}, v.Suffixes("sns-topic"))
		assert.Equal(t, 2, v.Count("kms-key"))
		assert.Equal(t, 2, v.Count("sns-subscription"), "親の1つあたり 1 × この置き場の親 2")
		assert.NotContains(t, v.Kinds, "chatbot-slack-channel")
	})

	t.Run("資源の落ちない置き場は、種類を1つも持たない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, spreadDecl(t).At("eu-west-1", tokyo).Kinds)
		assert.Empty(t, valid(t).At(ExtraRegion, tokyo).Kinds)
	})

	t.Run("region を書かない宣言の run の region は、元の宣言と同じ", func(t *testing.T) {
		t.Parallel()

		d := valid(t)
		assert.Equal(t, d, d.At(tokyo, tokyo))

		network, err := read(t, networkJSON)
		require.NoError(t, err)

		v := network.At(tokyo, tokyo)
		assert.Equal(t, network.Kinds, v.Kinds)
		assert.Empty(t, v.Residue)
	})

	t.Run("元の宣言を書き換えない", func(t *testing.T) {
		t.Parallel()

		d := spreadDecl(t)
		_ = d.At(ExtraRegion, tokyo)

		assert.Equal(t, spreadDecl(t), d)
	})
}

func TestDeclaration_Count_parent(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)
	assert.Equal(t, 2, d.Count("sns-subscription"), "親の1つあたり 1 × 親 2")
	assert.Zero(t, d.Recorded("sns-subscription"), "記録は識別子を持たない")
}

func TestRecord_invalid_region(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)

	t.Run("要素の region の鍵の ARN を持つ記録を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, spreadRecord().invalid(spreadRun, d))
	})

	swap := func(rec *Record, i int, output, region, id string) {
		arn := "arn:aws:kms:" + region + ":111111111111:key/" + id
		rec.Resources["kms-key"][i], rec.Outputs[output] = arn, arn
	}

	t.Run("us-east-1 の要素の鍵の ARN が run の region なら受けない", func(t *testing.T) {
		t.Parallel()

		rec := spreadRecord()
		swap(&rec, 1, "east_key_arn", tokyo, eastKey)
		assert.Equal(t, "east_key_arn", rec.invalid(spreadRun, d))
	})

	t.Run("run の region の要素の鍵の ARN が us-east-1 なら受けない", func(t *testing.T) {
		t.Parallel()

		rec := spreadRecord()
		swap(&rec, 0, "key_arn", ExtraRegion, spreadKey)
		assert.Equal(t, "key_arn", rec.invalid(spreadRun, d))
	})

	t.Run("親の名前で見分ける種類は、空の配列を持つ（欠けと、識別子を持つ記録を受けない）", func(t *testing.T) {
		t.Parallel()

		rec := spreadRecord()
		delete(rec.Resources, "sns-subscription")
		assert.Equal(t, "resources", rec.invalid(spreadRun, d))

		rec = spreadRecord()
		rec.Resources["sns-subscription"] = []string{"x"}
		assert.Equal(t, "sns-subscription", rec.invalid(spreadRun, d))
	})
}

func TestRecordFromOutputs_region(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)

	t.Run("output から、宣言の順の記録を組む", func(t *testing.T) {
		t.Parallel()

		rec, err := RecordFromOutputs(spreadOutputs(t, spreadRecord()), spreadRun, d)
		require.NoError(t, err)
		assert.Equal(t, spreadRecord(), rec)
	})

	t.Run("us-east-1 の要素の鍵の output が run の region の ARN なら ErrOutputs", func(t *testing.T) {
		t.Parallel()

		rec := spreadRecord()
		rec.Outputs["east_key_arn"] = "arn:aws:kms:" + tokyo + ":111111111111:key/" + eastKey

		_, err := RecordFromOutputs(spreadOutputs(t, rec), spreadRun, d)
		require.ErrorIs(t, err, ErrOutputs)
	})
}

func TestRecord_At(t *testing.T) {
	t.Parallel()

	d, rec := spreadDecl(t), spreadRecord()
	p := spreadRun + "-sandbox-ops-"

	t.Run("run の region の記録は、region を書かない要素の識別子を、宣言の順で持つ", func(t *testing.T) {
		t.Parallel()

		v := rec.At(d, tokyo)
		assert.Equal(t, map[string][]string{
			"sns-topic": {p + "notification"}, "kms-key": {rec.Outputs["key_arn"]}, "kms-alias": {"alias/" + p + "notification"},
			"iam-role": {p + "heartbeat", p + "chat"}, "iam-policy": {p + "chat-read"},
			"scheduler-schedule-group": {p + "heartbeat"}, "scheduler-schedule": {p + "heartbeat"}, "sns-subscription": {},
		}, v.Resources)
		assert.Equal(t, []string{spreadKey}, v.KeyIDs())
		assert.Equal(t, tokyo, v.Region)
		assert.Equal(t, spreadRun, v.Project)
	})

	t.Run("us-east-1 の記録は、region を書いた要素の識別子だけを持つ", func(t *testing.T) {
		t.Parallel()

		v := rec.At(d, ExtraRegion)
		assert.Equal(t, map[string][]string{
			"sns-topic": {p + "notification-us-east-1"}, "kms-key": {rec.Outputs["east_key_arn"]}, "kms-alias": {"alias/" + p + "notification-us-east-1"},
			"scheduler-schedule-group": {p + "us-east-1"}, "scheduler-schedule": {p + "us-east-1"}, "sns-subscription": {},
		}, v.Resources)
		assert.Equal(t, []string{eastKey}, v.KeyIDs())
		assert.Equal(t, ExtraRegion, v.Region)
	})

	t.Run("置き場の決まった種類の記録は、その置き場にだけ在る", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, map[string][]string{"chatbot-slack-channel": {p + "chat"}}, rec.At(d, oregon).Resources)
	})

	t.Run("記録の ID で見分ける種類は、run の region の記録に、そのまま在る", func(t *testing.T) {
		t.Parallel()

		network, err := read(t, networkJSON)
		require.NoError(t, err)

		full := Record{Project: "itpa1a2b3c4d1", Region: tokyo, Resources: map[string][]string{
			"vpc": {"vpc-0a"}, "subnet": {"subnet-0a", "subnet-0c"}, "route-table": {"rtb-0a"}, "security-group": {"sg-0a", "sg-0b"},
			"vpc-endpoint": {}, "sns-topic": {"itpa1a2b3c4d1-sandbox-notify"},
		}}

		assert.Equal(t, full.Resources, full.At(network, tokyo).Resources)
	})
}

func Test_keyARN(t *testing.T) {
	t.Parallel()

	arn := "arn:aws:kms:" + ExtraRegion + ":111111111111:key/" + eastKey

	assert.True(t, keyARN(arn, eastKey, ExtraRegion))
	assert.False(t, keyARN(arn, eastKey, tokyo), "別の region")
	assert.False(t, keyARN(arn, spreadKey, ExtraRegion), "別の鍵")
}

func TestKinds_places(t *testing.T) {
	t.Parallel()

	t.Run("置き場の決まった種類は、Chatbot の構成（us-west-2）だけで、region を書く印を持たない", func(t *testing.T) {
		t.Parallel()

		placed := map[string]string{}

		for _, k := range Kinds() {
			if k.Place != "" {
				placed[k.Name] = k.Place

				assert.False(t, k.PerRegion, k.Name)
			}
		}

		assert.Equal(t, map[string]string{"chatbot-slack-channel": oregon}, placed)
	})

	t.Run("親の名前で見分ける種類は、名前で見分ける親を持ち、消し方が none だけで、空の一覧を受ける", func(t *testing.T) {
		t.Parallel()

		var byParent []string

		for _, k := range Kinds() {
			if k.Identity != ByParent {
				assert.Empty(t, k.Parent, k.Name)

				continue
			}

			byParent = append(byParent, k.Name)

			assert.Equal(t, ByName, mustKind(t, k.Parent).Identity, k.Name)
			assert.Equal(t, []string{DeleteNone}, k.Deletes, k.Name)
			assert.True(t, k.EmptyOK, k.Name)
			assert.Nil(t, k.Form("p", []string{"a"}, tokyo), k.Name)
			assert.Nil(t, k.IDPattern(), k.Name)
		}

		assert.Equal(t, []string{"sns-subscription", "events-target"}, byParent)
	})
}

func TestDeclaration_Places_keysOnly(t *testing.T) {
	t.Parallel()

	// 鍵だけが落ちる region も、置き場に数える（名前を持つ種類が同じ region に無くても）。
	d := Declaration{Kinds: map[string]KindDecl{
		"iam-role": {Names: []Name{{Name: "a"}}}, "kms-key": {Keys: []KeyOutputs{{ARNOutput: "k_arn", IDOutput: "k_id", Region: ExtraRegion}}},
	}}

	assert.Equal(t, []string{tokyo, ExtraRegion}, d.Places(tokyo))
	assert.Equal(t, []string{"kms-key"}, d.At(ExtraRegion, tokyo).DeclaredKinds())
	assert.Equal(t, []string{"iam-role"}, d.At(tokyo, tokyo).DeclaredKinds())
}

func TestReadDeclaration_regionSpelling(t *testing.T) {
	t.Parallel()

	const eastTopic = `"output":"east_topic_name","region":"us-east-1"`

	t.Run("JSON の escape で書いた us-east-1 も、同じ値として読む", func(t *testing.T) {
		t.Parallel()

		// `-` を、JSON の escape（バックスラッシュ・u・002d）で書く。
		escaped := strings.Replace(eastTopic, "us-east", "us"+string(rune(0x5c))+"u002deast", 1)
		require.NotEqual(t, eastTopic, escaped)
		require.Contains(t, escaped, "u002d")

		d, err := read(t, spreadWith(t, eastTopic, escaped))
		require.NoError(t, err)
		assert.Equal(t, ExtraRegion, d.Kinds["sns-topic"].Names[1].Region)
	})

	t.Run("親の1つあたりの数は 99 まで受ける", func(t *testing.T) {
		t.Parallel()

		d, err := read(t, spreadWith(t, `"sns-subscription":{"count":1,`, `"sns-subscription":{"count":99,`))
		require.NoError(t, err)
		assert.Equal(t, 198, d.Count("sns-subscription"))
	})

	t.Run("空文字の names_output は、欄を省いた種類と同じに読まず、読めない宣言にする", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, spreadWith(t, `"sns-topic":{"names":[`, `"sns-topic":{"names_output":"","names":[`))
		require.ErrorIs(t, err, ErrDeclaration)
		assert.ErrorContains(t, err, "kinds の sns-topic の names_output が空です")

		_, err = read(t, networkWith(t, `"sns-topic":{"names":[`, `"sns-topic":{"names_output":"","names":[`))
		require.ErrorIs(t, err, ErrDeclaration)
	})
}

func TestRecord_At_runInExtraRegion(t *testing.T) {
	t.Parallel()

	d := spreadDecl(t)
	p := spreadRun + "-sandbox-ops-"

	rec := spreadRecord()
	rec.Region = ExtraRegion
	homeARN := "arn:aws:kms:" + ExtraRegion + ":111111111111:key/" + spreadKey
	rec.Resources["kms-key"][0], rec.Outputs["key_arn"] = homeARN, homeARN
	require.Empty(t, rec.invalid(spreadRun, d))

	v := rec.At(d, ExtraRegion)
	assert.Equal(t, []string{p + "notification", p + "notification-us-east-1"}, v.Resources["sns-topic"])
	assert.Equal(t, []string{spreadKey, eastKey}, v.KeyIDs())
	assert.Equal(t, []string{p + "heartbeat", p + "chat"}, v.Resources["iam-role"])
	assert.NotContains(t, v.Resources, "chatbot-slack-channel")
	assert.Equal(t, rec.Outputs, v.Outputs, "置き場ごとの記録は、元の Outputs を全部持つ")

	assert.Equal(t, map[string][]string{"chatbot-slack-channel": {p + "chat"}}, rec.At(d, oregon).Resources)
}

func TestRecord_At_partition(t *testing.T) {
	t.Parallel()

	d, rec := spreadDecl(t), spreadRecord()

	// 置き場ごとの記録の識別子を、数える関数を通さずに集め、元の記録の固定の一覧と突き合わせる。
	var got []string

	for _, at := range []string{tokyo, ExtraRegion, oregon} {
		v := rec.At(d, at)
		assert.Equal(t, rec.Outputs, v.Outputs, at)

		for kind, ids := range v.Resources {
			for _, id := range ids {
				got = append(got, kind+" "+id)
			}
		}
	}

	p := spreadRun + "-sandbox-ops-"
	assert.ElementsMatch(t, []string{
		"sns-topic " + p + "notification", "sns-topic " + p + "notification-us-east-1",
		"kms-key " + rec.Outputs["key_arn"], "kms-key " + rec.Outputs["east_key_arn"],
		"kms-alias alias/" + p + "notification", "kms-alias alias/" + p + "notification-us-east-1",
		"iam-role " + p + "heartbeat", "iam-role " + p + "chat", "iam-policy " + p + "chat-read",
		"scheduler-schedule-group " + p + "heartbeat", "scheduler-schedule-group " + p + "us-east-1",
		"scheduler-schedule " + p + "heartbeat", "scheduler-schedule " + p + "us-east-1",
		"chatbot-slack-channel " + p + "chat",
	}, got)
}

// 名前に `/` を持てるか、持たなければならないかは、種類ごとに固定する（表の欄から対象を選ぶと、欄を誤った種類が検査から外れる）。
func TestKinds_nameGrammar(t *testing.T) {
	t.Parallel()

	slash := map[string]bool{
		"s3-bucket": true, "kms-alias": true, "iam-role": true, "log-group": true, "log-delivery-source": true, "log-delivery-destination": true,
		"metric-alarm": true, "cloudtrail-trail": true,
		"sns-topic": false, "iam-policy": false, "scheduler-schedule-group": false, "scheduler-schedule": false, "chatbot-slack-channel": false,
		"ecr-repository": true, "config-recorder": false, "config-delivery-channel": false, "events-rule": false, "sqs-queue": false,
	}
	required := map[string]bool{"ecr-repository": true}

	var named []string

	for _, k := range Kinds() {
		if k.Identity != ByName {
			continue
		}

		named = append(named, k.Name)

		allowed, ok := slash[k.Name]
		require.True(t, ok, k.Name)

		_, reason := KindDecl{Names: []Name{{Name: "sandbox/a", Output: "a_name"}}, Delete: DeleteNone}.invalid(k)
		assert.Equal(t, allowed, reason == "", k.Name)

		_, reason = KindDecl{Names: []Name{{Name: "sandbox-a", Output: "a_name"}}, Delete: DeleteNone}.invalid(k)
		assert.Equal(t, !required[k.Name], reason == "", k.Name)
	}

	assert.Len(t, named, len(slash))
}

func TestDuplicateKeyExact(t *testing.T) {
	t.Parallel()

	t.Run("字面が同じ key の重なりは、どの深さでも重なりと読む", func(t *testing.T) {
		t.Parallel()

		for _, raw := range []string{`{"a":1,"a":2}`, `{"a":[{"b":1,"b":2}]}`, `{"a":1,"a":2}`} {
			assert.True(t, DuplicateKeyExact([]byte(raw)), raw)
		}
	})

	t.Run("大文字小文字だけが違う key は、重なりと読まない（DuplicateKey は読む）", func(t *testing.T) {
		t.Parallel()

		raw := []byte(`{"items":[{"name":"a","tags":{"Owner":"x","owner":"y"}}]}`)

		assert.False(t, DuplicateKeyExact(raw))
		assert.True(t, DuplicateKey(raw))
	})

	t.Run("重なりが無ければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, DuplicateKeyExact([]byte(`{"a":{"b":1},"b":[{"a":1},{"a":2}]}`)))
	})
}

func Test_duplicateKey(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"count":2,"Count":1}`)

	assert.True(t, duplicateKey(raw, true), "畳めば重なり")
	assert.False(t, duplicateKey(raw, false), "畳まなければ別の key")
	assert.True(t, duplicateKey([]byte(`{"a":1,"a":2}`), false))
	assert.False(t, duplicateKey([]byte(`{"a":1,"a":`[:7]), false), "読めない所の手前に重なりが無ければ false")
}
