package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// ec2PoliciesTF の値がすべて置かれ、declarative policy が管理する応答。
	ec2SerialGood   = `{"SerialConsoleAccessEnabled":false,"ManagedBy":"declarative-policy"}`
	ec2ImageGood    = `{"ImageBlockPublicAccessState":"block-new-sharing","ManagedBy":"declarative-policy"}`
	ec2SnapshotGood = `{"State":"block-all-sharing","ManagedBy":"declarative-policy"}`
	ec2MetadataGood = `{"AccountLevel":{"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled","ManagedBy":"declarative-policy","ManagedExceptionMessage":"managed by a declarative policy"}}`

	ec2DefaultsHead = "# 読む先: アカウント tabp-security の、使えるリージョンのうち使うリージョン（一覧は region ap-northeast-1 で読む）\n" +
		"# env security のアカウントの、ec2-defaults が課す値と管理主体（3.15 手順5）\n" +
		"✅ 資格情報のアカウントが、組織の tabp-security と同じ ID である\n"
	ec2DefaultsUnjudged = "# 判定しない項目（ec2-defaults が値を課さない）\n" +
		"  instance_metadata_defaults.http_endpoint = no_preference\n" +
		"  instance_metadata_defaults.instance_metadata_tags = no_preference\n"
	ec2ManagedTail = "、ManagedBy declarative-policy（期待 declarative-policy）\n"
)

var (
	ec2GetSerialArgs   = []string{"ec2", "get-serial-console-access-status"}
	ec2GetImageArgs    = []string{"ec2", "get-image-block-public-access-state"}
	ec2GetSnapshotArgs = []string{"ec2", "get-snapshot-block-public-access-state"}
	ec2GetMetadataArgs = []string{"ec2", "get-instance-metadata-defaults"}

	// ec2DefaultsGetOrder は、1つのリージョンで起動する読み取りの順（属性の名前の順）。
	ec2DefaultsGetOrder = [][]string{ec2GetImageArgs, ec2GetMetadataArgs, ec2GetSerialArgs, ec2GetSnapshotArgs}
)

// ec2DefaultsGoodLines は、region で ec2PoliciesTF の課す項目のすべてが揃ったときの行。
func ec2DefaultsGoodLines(region string) string {
	return "✅ " + region + ` image_block_public_access.state = block_new_sharing: 値 "block-new-sharing"（期待 "block-new-sharing"）` + ec2ManagedTail +
		"✅ " + region + " instance_metadata_defaults.http_put_response_hop_limit = 2: 値 2（期待 2）" + ec2ManagedTail +
		"✅ " + region + ` instance_metadata_defaults.http_tokens = required: 値 "required"（期待 "required"）` + ec2ManagedTail +
		"✅ " + region + ` instance_metadata_defaults.http_tokens_enforced = enabled: 値 "enabled"（期待 "enabled"）` + ec2ManagedTail +
		"✅ " + region + " serial_console_access.status = disabled: 値 false（期待 false）" + ec2ManagedTail +
		"✅ " + region + ` snapshot_block_public_access.state = block_all_sharing: 値 "block-all-sharing"（期待 "block-all-sharing"）` + ec2ManagedTail
}

// ec2DefaultsWorld は、security のアカウントの資格情報が組織の ID と一致し、regions が使え、どのリージョンでも ec2PoliciesTF の
// 値が置かれ、declarative policy が管理する世界。
func ec2DefaultsWorld(t *testing.T, regions ...string) *regionAWS {
	t.Helper()

	return &regionAWS{t: t, responses: map[string]awsResult{
		at(testRegion, ec2OrgArgs):           ok(ec2OrgAccounts),
		at(testRegion, ec2CallerArgs):        ok(ec2SecurityCaller),
		at(testRegion, ec2AccountArgs):       ok(ec2SecurityAccount),
		at(testRegion, ec2RegionsArgs):       ok(ec2RegionsJSON(regions...)),
		at(ec2AnyRegion, ec2GetSerialArgs):   ok(ec2SerialGood),
		at(ec2AnyRegion, ec2GetImageArgs):    ok(ec2ImageGood),
		at(ec2AnyRegion, ec2GetSnapshotArgs): ok(ec2SnapshotGood),
		at(ec2AnyRegion, ec2GetMetadataArgs): ok(ec2MetadataGood),
	}}
}

// ec2DefaultsFlatWorld は、region と profile を区別しない fakeAWS への、ec2DefaultsWorld と同じ応答（使えるリージョンは1つ）。
func ec2DefaultsFlatWorld() map[string]awsResult {
	join := func(args []string) string { return strings.Join(args, " ") }

	return map[string]awsResult{
		join(ec2OrgArgs):         ok(ec2OrgAccounts),
		join(ec2CallerArgs):      ok(ec2SecurityCaller),
		join(ec2AccountArgs):     ok(ec2SecurityAccount),
		join(ec2RegionsArgs):     ok(ec2RegionsJSON(testRegion)),
		join(ec2GetSerialArgs):   ok(ec2SerialGood),
		join(ec2GetImageArgs):    ok(ec2ImageGood),
		join(ec2GetSnapshotArgs): ok(ec2SnapshotGood),
		join(ec2GetMetadataArgs): ok(ec2MetadataGood),
	}
}

// runEc2Defaults は、policies の ec2-defaults で checkEc2Defaults を起動し、出力を返す。
func runEc2Defaults(t *testing.T, f *regionAWS, policies string) (string, error) {
	t.Helper()

	o := ec2ImpactOptions(f)
	o.readFile = readFiles(withFile(ec2Files(), policiesFile, policies))

	var out bytes.Buffer

	err := checkEc2Defaults(o, f.client(), &out, testOrg(t))

	return out.String(), err
}

// ec2DefaultsStateOf は、ManagedBy が managedBy で、src（JSON の object）の値を持つ ec2DefaultsState。
func ec2DefaultsStateOf(t *testing.T, managedBy, src string) ec2DefaultsState {
	t.Helper()

	var values map[string]json.RawMessage

	require.NoError(t, json.Unmarshal([]byte(src), &values))

	return ec2DefaultsState{values: values, managedBy: managedBy}
}

func Test_planEc2Defaults(t *testing.T) {
	t.Parallel()

	t.Run("期待値が nil なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		gets, err := planEc2Defaults(nil)
		require.ErrorIs(t, err, errDeclShape)
		assert.Nil(t, gets)
	})

	t.Run("期待値が空の対応なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		gets, err := planEc2Defaults(map[string]ec2Expectation{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Nil(t, gets)
	})

	t.Run("属性を読む操作が対応に無ければ、その項目を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		want := map[string]ec2Expectation{"serial_console_access.status": {attribute: "vpc_block_public_access", key: "SerialConsoleAccessEnabled", value: "false"}}
		_, err := planEc2Defaults(want)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "serial_console_access.status（属性 vpc_block_public_access）")
	})

	t.Run("項目が表に無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		want := map[string]ec2Expectation{"serial_console_access.other": {attribute: "serial_console_access", key: "Other", value: "false"}}
		_, err := planEc2Defaults(want)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("期待値の属性が表の項目の属性と違えば errDeclShape", func(t *testing.T) {
		t.Parallel()

		want := map[string]ec2Expectation{"serial_console_access.status": {attribute: "image_block_public_access", key: "SerialConsoleAccessEnabled", value: "false"}}
		_, err := planEc2Defaults(want)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("属性の名前の順に1回ずつの読み取りにし、同じ属性の項目を path の順に持つ", func(t *testing.T) {
		t.Parallel()

		gets, err := planEc2Defaults(ec2Want)
		require.NoError(t, err)
		require.Len(t, gets, 4)

		assert.Equal(t, ec2DefaultsGet{
			read:  ec2DefaultsRead{operation: "get-image-block-public-access-state"},
			items: []ec2DefaultsItem{{path: "image_block_public_access.state", key: "ImageBlockPublicAccessState", policy: "block_new_sharing", want: `"block-new-sharing"`, known: []string{`"block-new-sharing"`, `"unblocked"`}}},
		}, gets[0])

		assert.Equal(t, ec2DefaultsRead{operation: "get-instance-metadata-defaults", within: "AccountLevel"}, gets[1].read)
		require.Len(t, gets[1].items, 3)
		assert.Equal(t, "instance_metadata_defaults.http_put_response_hop_limit", gets[1].items[0].path)
		assert.Equal(t, "2", gets[1].items[0].want)
		assert.Len(t, gets[1].items[0].known, 65)
		assert.Contains(t, gets[1].items[0].known, "-1")
		assert.Equal(t, ec2DefaultsItem{path: "instance_metadata_defaults.http_tokens", key: "HttpTokens", policy: "required", want: `"required"`, known: []string{`"no-preference"`, `"optional"`, `"required"`}}, gets[1].items[1])
		assert.Equal(t, "instance_metadata_defaults.http_tokens_enforced", gets[1].items[2].path)
		assert.Equal(t, []string{`"disabled"`, `"enabled"`, `"no-preference"`}, gets[1].items[2].known)

		assert.Equal(t, ec2DefaultsGet{
			read:  ec2DefaultsRead{operation: "get-serial-console-access-status"},
			items: []ec2DefaultsItem{{path: "serial_console_access.status", key: "SerialConsoleAccessEnabled", policy: "disabled", want: "false", known: []string{"false", "true"}}},
		}, gets[2])

		assert.Equal(t, ec2DefaultsRead{operation: "get-snapshot-block-public-access-state"}, gets[3].read)
		assert.Equal(t, []string{`"block-all-sharing"`, `"block-new-sharing"`, `"unblocked"`}, gets[3].items[0].known)
	})

	t.Run("値を課さない項目だけの属性は読まない", func(t *testing.T) {
		t.Parallel()

		want, err := ec2ReadWith(t, map[string]string{
			ec2TokensPath: "no_preference", ec2EnforcedPath: "no_preference", "instance_metadata_defaults.http_put_response_hop_limit": "-1",
		})
		require.NoError(t, err)

		gets, err := planEc2Defaults(want)
		require.NoError(t, err)
		require.Len(t, gets, 3)

		for _, get := range gets {
			assert.NotEqual(t, "get-instance-metadata-defaults", get.read.operation)
		}
	})
}

func Test_readEc2DefaultsState(t *testing.T) {
	t.Parallel()

	serial := ec2DefaultsReads["serial_console_access"]
	metadata := ec2DefaultsReads["instance_metadata_defaults"]

	t.Run("応答そのものの値と ManagedBy を、渡した region で読む", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(ec2OtherRegion, ec2GetSerialArgs)] = ok(`{"SerialConsoleAccessEnabled":true,"ManagedBy":"account"}`)

		got, err := readEc2DefaultsState(f.client(), ec2OtherRegion, serial)
		require.NoError(t, err)
		assert.Equal(t, ec2ManagedByAccount, got.managedBy)
		assert.JSONEq(t, "true", string(got.values["SerialConsoleAccessEnabled"]))
		assert.Equal(t, []string{at(ec2OtherRegion, ec2GetSerialArgs)}, f.calls)
	})

	t.Run("within を持つ読み取りは、その object の値と ManagedBy を読み、外側の ManagedBy を使わない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2GetMetadataArgs)] = ok(`{"ManagedBy":"account","AccountLevel":{"HttpTokens":"required","ManagedBy":"declarative-policy"}}`)

		got, err := readEc2DefaultsState(f.client(), testRegion, metadata)
		require.NoError(t, err)
		assert.Equal(t, ec2ManagedByPolicy, got.managedBy)
		assert.JSONEq(t, `"required"`, string(got.values["HttpTokens"]))
	})

	t.Run("読み取りが拒まれれば errAWSFailed で、操作とリージョンを出し、stderr の ARN を出さない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2GetSerialArgs)] = fail(t, "An error occurred (UnauthorizedOperation) when calling the GetSerialConsoleAccessStatus operation: User: arn:aws:sts::222222222222:assumed-role/r/alice is not authorized")

		_, err := readEc2DefaultsState(f.client(), testRegion, serial)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "ec2 get-serial-console-access-status（ap-northeast-1）")
		assert.Contains(t, err.Error(), "UnauthorizedOperation")
		assert.NotContains(t, err.Error(), "alice")
	})

	for name, tc := range map[string]struct {
		read ec2DefaultsRead
		args []string
		body string
	}{
		"応答が object でない":                       {serial, ec2GetSerialArgs, `[]`},
		"ManagedBy が無い":                        {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false}`},
		"ManagedBy が null":                     {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false,"ManagedBy":null}`},
		"ManagedBy が文字列でない":                    {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false,"ManagedBy":1}`},
		"ManagedBy が空文字":                       {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false,"ManagedBy":""}`},
		"ManagedBy が知らない値":                     {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false,"ManagedBy":"service-control-policy"}`},
		"ManagedBy の大文字と小文字が違う":                {serial, ec2GetSerialArgs, `{"SerialConsoleAccessEnabled":false,"ManagedBy":"Declarative-Policy"}`},
		"AccountLevel が無い":                     {metadata, ec2GetMetadataArgs, `{"ManagedBy":"declarative-policy"}`},
		"AccountLevel が null":                  {metadata, ec2GetMetadataArgs, `{"AccountLevel":null}`},
		"AccountLevel が object でない":            {metadata, ec2GetMetadataArgs, `{"AccountLevel":"x"}`},
		"AccountLevel に ManagedBy が無く、外側にだけ在る": {metadata, ec2GetMetadataArgs, `{"ManagedBy":"declarative-policy","AccountLevel":{"HttpTokens":"required"}}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2DefaultsWorld(t, testRegion)
			f.responses[at(testRegion, tc.args)] = ok(tc.body)

			got, err := readEc2DefaultsState(f.client(), testRegion, tc.read)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Equal(t, ec2DefaultsState{}, got)
		})
	}
}

func Test_judgeEc2DefaultsItem(t *testing.T) {
	t.Parallel()

	serial := ec2DefaultsItem{path: "serial_console_access.status", key: "SerialConsoleAccessEnabled", policy: "disabled", want: "false", known: []string{"false", "true"}}
	hop := ec2DefaultsItem{path: "instance_metadata_defaults.http_put_response_hop_limit", key: "HttpPutResponseHopLimit", policy: "2", want: "2", known: []string{"-1", "1", "2", "3"}}
	tokens := ec2DefaultsItem{path: "instance_metadata_defaults.http_tokens", key: "HttpTokens", policy: "required", want: `"required"`, known: []string{`"no-preference"`, `"optional"`, `"required"`}}

	t.Run("値が等しく declarative policy の管理なら、一致として行を返す", func(t *testing.T) {
		t.Parallel()

		same, line, err := judgeEc2DefaultsItem("r", serial, ec2DefaultsStateOf(t, ec2ManagedByPolicy, `{"SerialConsoleAccessEnabled":false}`))
		require.NoError(t, err)
		assert.True(t, same)
		assert.Equal(t, "r serial_console_access.status = disabled: 値 false（期待 false）、ManagedBy declarative-policy（期待 declarative-policy）", line)
	})

	t.Run("値が等しくても account の管理なら、不一致として行に管理主体を出す", func(t *testing.T) {
		t.Parallel()

		same, line, err := judgeEc2DefaultsItem("r", serial, ec2DefaultsStateOf(t, ec2ManagedByAccount, `{"SerialConsoleAccessEnabled":false}`))
		require.NoError(t, err)
		assert.False(t, same)
		assert.Equal(t, "r serial_console_access.status = disabled: 値 false（期待 false）、ManagedBy account（期待 declarative-policy）", line)
	})

	t.Run("declarative policy の管理でも値が違えば、不一致として行に値を出す", func(t *testing.T) {
		t.Parallel()

		same, line, err := judgeEc2DefaultsItem("r", serial, ec2DefaultsStateOf(t, ec2ManagedByPolicy, `{"SerialConsoleAccessEnabled":true}`))
		require.NoError(t, err)
		assert.False(t, same)
		assert.Equal(t, "r serial_console_access.status = disabled: 値 true（期待 false）、ManagedBy declarative-policy（期待 declarative-policy）", line)
	})

	t.Run("数は、取りうる別の数なら不一致で、同じ数なら一致", func(t *testing.T) {
		t.Parallel()

		same, _, err := judgeEc2DefaultsItem("r", hop, ec2DefaultsStateOf(t, ec2ManagedByPolicy, `{"HttpPutResponseHopLimit":3}`))
		require.NoError(t, err)
		assert.False(t, same)

		same, _, err = judgeEc2DefaultsItem("r", hop, ec2DefaultsStateOf(t, ec2ManagedByPolicy, `{"HttpPutResponseHopLimit":2}`))
		require.NoError(t, err)
		assert.True(t, same)
	})

	t.Run("既定を持たない値は、読めない応答にせず、不一致として行に値を出す", func(t *testing.T) {
		t.Parallel()

		same, line, err := judgeEc2DefaultsItem("r", tokens, ec2DefaultsStateOf(t, ec2ManagedByAccount, `{"HttpTokens":"no-preference"}`))
		require.NoError(t, err)
		assert.False(t, same)
		assert.Equal(t, `r instance_metadata_defaults.http_tokens = required: 値 "no-preference"（期待 "required"）、ManagedBy account（期待 declarative-policy）`, line)

		same, line, err = judgeEc2DefaultsItem("r", hop, ec2DefaultsStateOf(t, ec2ManagedByAccount, `{"HttpPutResponseHopLimit":-1}`))
		require.NoError(t, err)
		assert.False(t, same)
		assert.Equal(t, "r instance_metadata_defaults.http_put_response_hop_limit = 2: 値 -1（期待 2）、ManagedBy account（期待 declarative-policy）", line)
	})

	for name, tc := range map[string]struct {
		item ec2DefaultsItem
		src  string
	}{
		"文字列が、取りうる値にも既定を持たない値にも無い": {tokens, `{"HttpTokens":"no_preference"}`},
		"数が、既定を持たない値の隣の 0":         {hop, `{"HttpPutResponseHopLimit":0}`},
		"既定を持たない数が文字列の -1":         {hop, `{"HttpPutResponseHopLimit":"-1"}`},
		"false を期待する key が無い":      {serial, `{}`},
		"false を期待する key が null":   {serial, `{"SerialConsoleAccessEnabled":null}`},
		"bool を期待する key が文字列":      {serial, `{"SerialConsoleAccessEnabled":"false"}`},
		"bool を期待する key が数の 0":     {serial, `{"SerialConsoleAccessEnabled":0}`},
		"数を期待する key が無い":           {hop, `{}`},
		"数 2 を期待する key が文字列の 2":    {hop, `{"HttpPutResponseHopLimit":"2"}`},
		"数 2 を期待する key が 2.0":      {hop, `{"HttpPutResponseHopLimit":2.0}`},
		"数が取りうる値の外":                {hop, `{"HttpPutResponseHopLimit":65}`},
		"key の大文字と小文字が違う":          {serial, `{"serialConsoleAccessEnabled":false}`},
	} {
		t.Run(name+"なら、不一致の行にせず errAWSResponse", func(t *testing.T) {
			t.Parallel()

			same, line, err := judgeEc2DefaultsItem("r", tc.item, ec2DefaultsStateOf(t, ec2ManagedByPolicy, tc.src))
			require.ErrorIs(t, err, errAWSResponse)
			assert.False(t, same)
			assert.Empty(t, line)
			assert.Contains(t, err.Error(), "r の "+tc.item.path)
		})
	}
}

func Test_checkEc2Defaults(t *testing.T) {
	t.Parallel()

	identity := []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs), at(testRegion, ec2AccountArgs)}

	t.Run("使うリージョンの外の使えるリージョンは読まずに名指し、使うリージョンだけを判定する", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, "eu-west-1", "us-east-1")
		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.NoError(t, err)
		assert.Contains(t, out, "# 読まないリージョン（1: eu-west-1）: 使うリージョンの外の要求は、SCP（deny-enable-region）が人の profile に拒む。"+ec2SkippedValues+"\n")

		for _, c := range f.calls {
			assert.NotContains(t, c, "eu-west-1", c)
		}
	})

	t.Run("使えるリージョンに使うリージョンが1つも無ければ errAWSResponse で、設定を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, "eu-west-1")
		_, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, 4)
	})

	t.Run("policy に対応の表に無い項目が在れば errDeclShape で、aws を1つも起動しない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		out, err := runEc2Defaults(t, f, strings.Replace(ec2PoliciesTF, `http_endpoint               = { "@@assign" = "no_preference" }`, `http_endpoint               = { "@@assign" = "enabled" }`, 1))
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
		assert.Empty(t, out)
	})

	t.Run("表の項目の値が対応に無ければ errDeclShape で、aws を1つも起動しない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		_, err := runEc2Defaults(t, f, ec2PolicyWith(t, map[string]string{"serial_console_access.status": "no_preference"}))
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("資格情報のアカウントが組織の ID と違えば errPrecondition で、リージョンも設定も読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2CallerArgs)] = ok(`{"UserId":"AROAEXAMPLE:alice","Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/AWSReservedSSO_tabp-read-only_0/alice"}`)

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errPrecondition)
		assert.Equal(t, identity[:2], f.calls)
		assert.NotContains(t, out, "✅")
	})

	t.Run("使えるリージョンが0件なら errAWSResponse で、設定を読まず、✅ を出さない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t)
		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotErrorIs(t, err, errNG)
		assert.Equal(t, append(slices.Clone(identity), at(testRegion, ec2RegionsArgs)), f.calls)
		assert.NotContains(t, out, "✅")
	})

	t.Run("同じ名前のリージョンが2つ在れば errAWSResponse で、設定を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion, testRegion)
		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Zero(t, f.ran("ec2 get-serial-console-access-status"))
		assert.NotContains(t, out, "✅")
	})

	t.Run("途中のリージョンの読み取りが拒まれれば、先に不一致が在っても errAWSFailed で止まり、後を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(testRegion, ec2GetImageArgs)] = ok(`{"ImageBlockPublicAccessState":"unblocked","ManagedBy":"account"}`)
		f.responses[at(ec2OtherRegion, ec2GetSerialArgs)] = fail(t, "An error occurred (UnauthorizedOperation) when calling the GetSerialConsoleAccessStatus operation: User: arn:aws:sts::222222222222:assumed-role/r/alice is not authorized")

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errNG)
		assert.Contains(t, err.Error(), "ec2 get-serial-console-access-status（us-east-1）")
		assert.NotContains(t, err.Error(), "alice")
		assert.Contains(t, out, "❌ ap-northeast-1 image_block_public_access.state")
		assert.NotContains(t, out, "# 判定した組")
		assert.NotContains(t, f.calls, at(ec2OtherRegion, ec2GetSnapshotArgs))
	})

	for name, tc := range map[string]struct {
		args []string
		body string
		// item は、読めなかった項目の path の頭。そのリージョンのその項目に ✅ を出していないことを確かめる。
		item string
	}{
		"ManagedBy が無い":                            {ec2GetSnapshotArgs, `{"State":"block-all-sharing"}`, "snapshot_block_public_access.state"},
		"ManagedBy が知らない値":                         {ec2GetSnapshotArgs, `{"State":"block-all-sharing","ManagedBy":"organization"}`, "snapshot_block_public_access.state"},
		"AccountLevel が無い":                         {ec2GetMetadataArgs, `{}`, "instance_metadata_defaults."},
		"AccountLevel が空の object":                  {ec2GetMetadataArgs, `{"AccountLevel":{}}`, "instance_metadata_defaults."},
		"false を課す SerialConsoleAccessEnabled が無い": {ec2GetSerialArgs, `{"ManagedBy":"declarative-policy"}`, "serial_console_access.status"},
		"数 2 を課す HttpPutResponseHopLimit が文字列の 2":  {ec2GetMetadataArgs, `{"AccountLevel":{"HttpTokens":"required","HttpPutResponseHopLimit":"2","HttpTokensEnforced":"enabled","ManagedBy":"declarative-policy"}}`, "instance_metadata_defaults.http_put_response_hop_limit"},
		"課す項目の1つだけが AccountLevel に無い":              {ec2GetMetadataArgs, `{"AccountLevel":{"HttpTokens":"required","HttpPutResponseHopLimit":2,"ManagedBy":"declarative-policy"}}`, "instance_metadata_defaults.http_tokens_enforced"},
		"State が知らない値":                             {ec2GetSnapshotArgs, `{"State":"block-everything","ManagedBy":"declarative-policy"}`, "snapshot_block_public_access.state"},
		"値が、取りうる値にも既定を持たない値にも無い":                   {ec2GetMetadataArgs, `{"AccountLevel":{"HttpTokens":"no_preference","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled","ManagedBy":"declarative-policy"}}`, "instance_metadata_defaults.http_tokens "},
		"応答が null":                                 {ec2GetImageArgs, `null`, "image_block_public_access.state"},
	} {
		t.Run("後のリージョンで"+name+"なら、❌ にも ✅ にもせず errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion)
			f.responses[at(ec2OtherRegion, tc.args)] = ok(tc.body)

			out, err := runEc2Defaults(t, f, ec2PoliciesTF)
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotErrorIs(t, err, errNG)
			assert.Contains(t, out, ec2DefaultsGoodLines(testRegion))
			assert.NotContains(t, out, "✅ "+ec2OtherRegion+" "+tc.item)
			assert.NotContains(t, out, "❌")
			assert.NotContains(t, out, "# 判定した組")
		})
	}

	t.Run("policy が効く前の値（既定を持たない値で、ManagedBy が account）は errNG で、残りの項目とリージョンも判定する", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(testRegion, ec2GetMetadataArgs)] = ok(`{"AccountLevel":{"HttpTokens":"no-preference","HttpPutResponseHopLimit":-1,"HttpTokensEnforced":"no-preference","ManagedBy":"account"}}`)

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errNG)

		for _, line := range []string{
			"❌ ap-northeast-1 instance_metadata_defaults.http_put_response_hop_limit = 2: 値 -1（期待 2）、ManagedBy account（期待 declarative-policy）\n",
			`❌ ap-northeast-1 instance_metadata_defaults.http_tokens = required: 値 "no-preference"（期待 "required"）、ManagedBy account（期待 declarative-policy）` + "\n",
			`❌ ap-northeast-1 instance_metadata_defaults.http_tokens_enforced = enabled: 値 "no-preference"（期待 "enabled"）、ManagedBy account（期待 declarative-policy）` + "\n",
			"✅ ap-northeast-1 serial_console_access.status = disabled: 値 false（期待 false）" + ec2ManagedTail,
			`✅ ap-northeast-1 snapshot_block_public_access.state = block_all_sharing: 値 "block-all-sharing"（期待 "block-all-sharing"）` + ec2ManagedTail,
		} {
			assert.Contains(t, out, line)
		}

		assert.Contains(t, out, ec2DefaultsGoodLines(ec2OtherRegion))
		assert.Contains(t, out, "# 判定した組: 12（リージョン 2 × 課す項目 6）、❌ 3\n")
	})

	t.Run("リージョンの一覧の読み取りが拒まれれば errAWSFailed で、設定の読み取りを1つも起動しない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2RegionsArgs)] = fail(t, "An error occurred (UnauthorizedOperation) when calling the DescribeRegions operation: User: arn:aws:sts::222222222222:assumed-role/r/alice is not authorized")

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errAWSResponse)
		assert.NotErrorIs(t, err, errNG)
		assert.Equal(t, append(slices.Clone(identity), at(testRegion, ec2RegionsArgs)), f.calls)

		for _, args := range ec2DefaultsGetOrder {
			assert.Zero(t, f.ran(op(args)))
		}

		assert.NotContains(t, out, "✅")
		assert.NotContains(t, out, "# 判定した組")
	})

	t.Run("既定を持たない値を持たない項目が no_preference の policy は、対応に無い値として errDeclShape で、aws を1つも起動せず、判定した組の行を出さない", func(t *testing.T) {
		t.Parallel()

		// 値を課さない値を持たない項目（serial_console_access など）は、no_preference を対応の表に持たないので、そこで止まる。
		// 期待値が0件のまま planEc2Defaults に届く形は policies.tf からは作れず、Test_planEc2Defaults が持つ。
		f := ec2DefaultsWorld(t, testRegion)
		out, err := runEc2Defaults(t, f, ec2PolicyWith(t, map[string]string{
			"serial_console_access.status": "no_preference", ec2ImagePath: "no_preference", ec2SnapshotPath: "no_preference",
			ec2TokensPath: "no_preference", ec2EnforcedPath: "no_preference", "instance_metadata_defaults.http_put_response_hop_limit": "-1",
		}))
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
		assert.NotContains(t, out, "# 判定した組")
		assert.NotContains(t, out, "✅")
	})

	t.Run("policies.tf を1回だけ読み、期待値と判定しない項目を同じ読み取りから作る", func(t *testing.T) {
		t.Parallel()

		// 2回目からの読み取りは、http_tokens に値を課さない別の宣言を返す。2回読めば、期待値と判定しない項目の一覧が食い違う。
		first := readFiles(ec2Files())
		later := readFiles(withFile(ec2Files(), policiesFile, ec2PolicyWith(t, map[string]string{ec2TokensPath: "no_preference"})))
		reads := 0

		f := ec2DefaultsWorld(t, testRegion)
		o := ec2ImpactOptions(f)
		o.readFile = func(name string) ([]byte, error) {
			if !strings.HasSuffix(name, policiesFile) {
				return first(name)
			}

			reads++
			if reads > 1 {
				return later(name)
			}

			return first(name)
		}

		var out bytes.Buffer

		require.NoError(t, checkEc2Defaults(o, f.client(), &out, testOrg(t)))
		assert.Equal(t, 1, reads)
		assert.Contains(t, out.String(), ec2DefaultsUnjudged+"✅ ")
		assert.Contains(t, out.String(), "✅ ap-northeast-1 instance_metadata_defaults.http_tokens = required")
		assert.Contains(t, out.String(), "# 判定した組: 6（リージョン 1 × 課す項目 6）、❌ 0\n")
	})

	t.Run("値が1つ違えば errNG で、残りの項目とリージョンも判定して数を出す", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(testRegion, ec2GetSnapshotArgs)] = ok(`{"State":"block-new-sharing","ManagedBy":"declarative-policy"}`)

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errNG)

		bad := `❌ ap-northeast-1 snapshot_block_public_access.state = block_all_sharing: 値 "block-new-sharing"（期待 "block-all-sharing"）` + ec2ManagedTail
		good := ec2DefaultsGoodLines(testRegion)
		first := good[:strings.LastIndex(strings.TrimSuffix(good, "\n"), "\n")+1] + bad

		assert.Equal(t, ec2DefaultsHead+
			"✅ 使えるリージョンを読んだ（2: ap-northeast-1・us-east-1）\n"+
			ec2DefaultsUnjudged+
			first+
			ec2DefaultsGoodLines(ec2OtherRegion)+
			"# 判定した組: 12（リージョン 2 × 課す項目 6）、❌ 1\n",
			out)
	})

	t.Run("値が同じでも ManagedBy が account なら errNG で、その読み取りの項目のすべてを ❌ にする", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(ec2OtherRegion, ec2GetMetadataArgs)] = ok(strings.Replace(ec2MetadataGood, `"ManagedBy":"declarative-policy"`, `"ManagedBy":"account"`, 1))
		f.responses[at(ec2OtherRegion, ec2GetSerialArgs)] = ok(`{"SerialConsoleAccessEnabled":false,"ManagedBy":"account"}`)

		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, ec2DefaultsGoodLines(testRegion))

		for _, line := range []string{
			"❌ us-east-1 instance_metadata_defaults.http_put_response_hop_limit = 2: 値 2（期待 2）、ManagedBy account（期待 declarative-policy）\n",
			`❌ us-east-1 instance_metadata_defaults.http_tokens = required: 値 "required"（期待 "required"）、ManagedBy account（期待 declarative-policy）` + "\n",
			`❌ us-east-1 instance_metadata_defaults.http_tokens_enforced = enabled: 値 "enabled"（期待 "enabled"）、ManagedBy account（期待 declarative-policy）` + "\n",
			"❌ us-east-1 serial_console_access.status = disabled: 値 false（期待 false）、ManagedBy account（期待 declarative-policy）\n",
		} {
			assert.Contains(t, out, line)
		}

		assert.Equal(t, 4, strings.Count(out, "❌ us-east-1 "))
		assert.NotContains(t, out, "❌ ap-northeast-1 ")
		assert.Contains(t, out, "# 判定した組: 12（リージョン 2 × 課す項目 6）、❌ 4\n")
	})

	t.Run("すべてのリージョンで揃えば nil で、member の profile と各リージョンへ読み取りだけを起動し、ID を出さない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, ec2OtherRegion, testRegion)
		out, err := runEc2Defaults(t, f, ec2PoliciesTF)
		require.NoError(t, err)
		assert.Equal(t, ec2DefaultsHead+
			"✅ 使えるリージョンを読んだ（2: ap-northeast-1・us-east-1）\n"+
			ec2DefaultsUnjudged+
			ec2DefaultsGoodLines(testRegion)+
			ec2DefaultsGoodLines(ec2OtherRegion)+
			"# 判定した組: 12（リージョン 2 × 課す項目 6）、❌ 0\n",
			out)

		// 組織の一覧だけが report の role の profile（--profile）で、ほかは make が渡した profile のまま起動する。
		want := append(slices.Clone(identity), at(testRegion, ec2RegionsArgs))
		for _, region := range []string{testRegion, ec2OtherRegion} {
			for _, args := range ec2DefaultsGetOrder {
				want = append(want, at(region, args))
			}
		}

		assert.Equal(t, want, f.calls)

		for _, call := range f.calls[1:] {
			assert.NotContains(t, call, "--profile")
		}

		assert.NotContains(t, out, "111111111111")
		assert.NotContains(t, out, "222222222222")
	})

	t.Run("期待値は fixture の宣言に従い、宣言を変えれば同じ応答が ❌ になり、応答も変えれば ✅ に戻る", func(t *testing.T) {
		t.Parallel()

		changed := ec2PolicyWith(t, map[string]string{ec2SnapshotPath: "block_new_sharing", "instance_metadata_defaults.http_put_response_hop_limit": "3"})

		f := ec2DefaultsWorld(t, testRegion)
		out, err := runEc2Defaults(t, f, changed)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, `❌ ap-northeast-1 snapshot_block_public_access.state = block_new_sharing: 値 "block-all-sharing"（期待 "block-new-sharing"）`)
		assert.Contains(t, out, "❌ ap-northeast-1 instance_metadata_defaults.http_put_response_hop_limit = 3: 値 2（期待 3）")
		assert.Contains(t, out, "# 判定した組: 6（リージョン 1 × 課す項目 6）、❌ 2\n")

		f = ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2GetSnapshotArgs)] = ok(`{"State":"block-new-sharing","ManagedBy":"declarative-policy"}`)
		f.responses[at(testRegion, ec2GetMetadataArgs)] = ok(strings.Replace(ec2MetadataGood, `"HttpPutResponseHopLimit":2`, `"HttpPutResponseHopLimit":3`, 1))
		out, err = runEc2Defaults(t, f, changed)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ ap-northeast-1 instance_metadata_defaults.http_put_response_hop_limit = 3: 値 3（期待 3）")
	})

	t.Run("値を課さない項目は判定せず、その一覧に出し、応答に無くても account の値でも通る", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		f.responses[at(testRegion, ec2GetMetadataArgs)] = ok(`{"AccountLevel":{"HttpTokens":"optional","HttpTokensEnforced":"enabled","ManagedBy":"declarative-policy"}}`)

		out, err := runEc2Defaults(t, f, ec2PolicyWith(t, map[string]string{ec2TokensPath: "no_preference", "instance_metadata_defaults.http_put_response_hop_limit": "-1"}))
		require.NoError(t, err)
		assert.Contains(t, out, "# 判定しない項目（ec2-defaults が値を課さない）\n"+
			"  instance_metadata_defaults.http_endpoint = no_preference\n"+
			"  instance_metadata_defaults.http_put_response_hop_limit = -1\n"+
			"  instance_metadata_defaults.http_tokens = no_preference\n"+
			"  instance_metadata_defaults.instance_metadata_tags = no_preference\n"+
			"✅ ")
		assert.NotContains(t, out, "✅ ap-northeast-1 instance_metadata_defaults.http_tokens =")
		assert.NotContains(t, out, "http_put_response_hop_limit = -1: ")
		assert.Contains(t, out, "# 判定した組: 4（リージョン 1 × 課す項目 4）、❌ 0\n")
	})

	t.Run("属性の項目のすべてが値を課さなければ、その属性を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2DefaultsWorld(t, testRegion)
		delete(f.responses, at(ec2AnyRegion, ec2GetMetadataArgs))

		out, err := runEc2Defaults(t, f, ec2PolicyWith(t, map[string]string{
			ec2TokensPath: "no_preference", ec2EnforcedPath: "no_preference", "instance_metadata_defaults.http_put_response_hop_limit": "-1",
		}))
		require.NoError(t, err)
		assert.Zero(t, f.ran("ec2 get-instance-metadata-defaults"))
		assert.Contains(t, out, "# 判定した組: 3（リージョン 1 × 課す項目 3）、❌ 0\n")
	})
}
