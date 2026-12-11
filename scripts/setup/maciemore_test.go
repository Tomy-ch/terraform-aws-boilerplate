package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	macieHome     = "eu-west-1"
	macieStgID    = "555555555555"
	macieStgEmail = "stg-secret@example.org"
	// macieMarker は、応答のどこに在っても出力・引数・error に現れてはならないメール。
	macieMarker = "marker-secret@example.org"
)

// macieHomeRegionsTF は、eu-west-1 を既定のリージョンに持つ default-regions の outputs.tf。
const macieHomeRegionsTF = `output "by_partition" {
	value = {
		aws = toset(["ap-northeast-1", "eu-west-1", "us-east-1"])
	}
}

output "used_by_partition" {
	value = {
		aws = toset([var.home_region, "us-east-1"])
	}
}
`

// regionalClient は、起動を f に記録したうえで、region と引数（--cli-input-json を除く）の組の応答を、by の先頭から順に差し替える
// client。by が尽きた組は f の応答を返す。
func regionalClient(f *fakeAWS, region string, by map[string]map[string][]awsResult, writes ...string) *client {
	c := testClient(f, writes...)
	c.region = region
	base := c.aws

	c.aws = func(args ...string) awsResult {
		r := base(args...)

		bare := stripCommon(args)
		if n := len(bare); n >= 2 && bare[n-2] == "--cli-input-json" {
			bare = bare[:n-2]
		}

		key := strings.Join(bare, " ")
		if q := by[args[len(args)-1]][key]; len(q) > 0 {
			by[args[len(args)-1]][key] = q[1:]

			return q[0]
		}

		return r
	}

	return c
}

func membersJSON(pairs ...string) string {
	var ms []string
	for i := 0; i+1 < len(pairs); i += 2 {
		ms = append(ms, `{"accountId":"`+pairs[i]+`","email":"`+macieMarker+`","relationshipStatus":"`+pairs[i+1]+`"}`)
	}

	return `{"members":[` + strings.Join(ms, ",") + `]}`
}

// macieRichWorld は、provider の region が eu-west-1 で、一覧に stg を足し、eu-west-1 では log-archive だけが、us-east-1 では
// dev だけが Enabled のメンバーである世界。足した後の list-members は3つとも Enabled を返す。
func macieRichWorld(t *testing.T) (*fakeAWS, *fakeAWS, options) {
	t.Helper()

	f, g := macieMembersWorld(t)
	f.responses[strings.Replace(accountIDsParam, ":"+testRegion+":", ":"+macieHome+":", 1)] = accountIDsOf(t,
		`{"log-archive":"`+auditLA+`","security":"`+macieSecurityID+`","dev":"`+macieDevID+`","stg":"`+macieStgID+`"}`)
	f.responses[listMacieMembers] = ok(membersJSON(auditLA, "Enabled", macieDevID, "Enabled", macieStgID, "Enabled"))
	g.responses[listOrgAccts] = ok(strings.Replace(macieAccountsJSON(), `]}`,
		`,{"Id":"`+macieStgID+`","Name":"tabp-stg","Email":"`+macieStgEmail+`","State":"ACTIVE"}]}`, 1))

	files := macieFiles()
	files[abRegionsPath] = macieHomeRegionsTF
	o := macieMembersOptions(g)
	o.region = macieHome
	o.readFile = readFiles(files)

	return f, g, o
}

// richBefore は、足す前の list-members の、リージョンごとの応答（足した後は f の応答）。
func richBefore() map[string]map[string][]awsResult {
	return map[string]map[string][]awsResult{
		macieHome:   {listMacieMembers: {ok(membersJSON(auditLA, "Enabled"))}},
		"us-east-1": {listMacieMembers: {ok(membersJSON(macieDevID, "Enabled"))}},
	}
}

type macieWrite struct{ region, accountID, email string }

// macieWrites は、create-member の呼び出しのそれぞれの region と、一時ファイルで渡した accountId と email。
func macieWrites(t *testing.T, f *fakeAWS) []macieWrite {
	t.Helper()

	var regions []string

	for _, c := range f.calls {
		if strings.HasPrefix(strings.Join(c, " "), macieCreateMember) {
			regions = append(regions, c[len(c)-1])
		}
	}

	require.Len(t, f.secrets, len(regions))

	out := make([]macieWrite, 0, len(regions))

	for i, s := range f.secrets {
		var in struct {
			Account struct {
				AccountID string `json:"accountId"`
				Email     string `json:"email"`
			} `json:"account"`
		}

		require.NoError(t, json.Unmarshal([]byte(s), &in))
		out = append(out, macieWrite{regions[i], in.Account.AccountID, in.Account.Email})
	}

	return out
}

func assertNoSecret(t *testing.T, err error, out string, clients ...*fakeAWS) {
	t.Helper()

	for _, email := range []string{macieMarker, macieLAEmail, macieDevEmail, macieStgEmail} {
		assert.NotContains(t, out, email)

		if err != nil {
			assert.NotContains(t, err.Error(), email)
		}

		for _, c := range clients {
			assert.NotContains(t, strings.Join(c.joined(), " "), email)
		}
	}
}

func addMacieMembersRegionalCases(t *testing.T) {
	t.Helper()

	t.Run("eu-west-1 が home で、リージョンごとに違う既存のメンバーと余分の env が在れば、足りない組だけを正しいメールで足す", func(t *testing.T) {
		t.Parallel()

		f, g, o := macieRichWorld(t)

		var out bytes.Buffer

		err := addMacieMembers(o, regionalClient(f, macieHome, richBefore(), macieCreateMember), ttyTerminal("tabp\n", &out))
		require.NoError(t, err)
		assert.ElementsMatch(t, []macieWrite{
			{macieHome, macieDevID, macieDevEmail}, {macieHome, macieStgID, macieStgEmail},
			{"us-east-1", auditLA, macieLAEmail}, {"us-east-1", macieStgID, macieStgEmail},
		}, macieWrites(t, f))
		assert.Equal(t, []string{macieHome, "us-east-1", macieHome, "us-east-1"}, calledRegionsOf(f, listMacieMembers))
		assert.Equal(t, []string{macieHome, "us-east-1"}, calledRegionsOf(f, getMacieSession))
		assert.Equal(t, []string{macieHome, "us-east-1"}, calledRegionsOf(f, describeMacieOrgConfig))
		assert.Equal(t, []string{macieHome, "us-east-1"}, calledRegionsOf(g, listMacieAdmins))
		assert.Contains(t, out.String(), "  済み: "+macieHome+": log-archive（Enabled）")
		assert.Contains(t, out.String(), "  済み: us-east-1: dev（Enabled）")
		assert.Contains(t, out.String(), "✅ 足した後: us-east-1: stg のメンバーの状態が Enabled")
		assertNoSecret(t, err, out.String(), f, g)
		assert.Empty(t, g.writes())
	})

	for name, tc := range map[string]struct {
		f    map[string][]awsResult
		g    map[string][]awsResult
		want error
	}{
		"後のリージョンの委任管理者が別のアカウント":         {g: map[string][]awsResult{listMacieAdmins: {ok(`{"adminAccounts":[{"accountId":"` + macieDevID + `","status":"ENABLED"}]}`)}}, want: errPrecondition},
		"後のリージョンの委任管理者が2つ（先が security）": {g: map[string][]awsResult{listMacieAdmins: {ok(`{"adminAccounts":[{"accountId":"` + macieSecurityID + `","status":"ENABLED"},{"accountId":"` + macieDevID + `","status":"ENABLED"}]}`)}}, want: errPrecondition},
		"後のリージョンの session が PAUSED":     {f: map[string][]awsResult{getMacieSession: {ok(`{"status":"PAUSED"}`)}}, want: errPrecondition},
		"後のリージョンの autoEnable が false":   {f: map[string][]awsResult{describeMacieOrgConfig: {ok(`{"autoEnable":false}`)}}, want: errPrecondition},
		"後のリージョンの組織の設定を読めない":            {f: map[string][]awsResult{describeMacieOrgConfig: {fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganizationConfiguration operation: x")}}, want: errAWSFailed},
		"後のリージョンのメンバーの一覧を読めない":          {f: map[string][]awsResult{listMacieMembers: {fail(t, "An error occurred (ThrottlingException) when calling the ListMembers operation: "+macieMarker)}}, want: errAWSFailed},
	} {
		t.Run(name+"なら、先のリージョンに足す組が在っても、打ち込みを求めずにどちらにも書かない", func(t *testing.T) {
			t.Parallel()

			f, g, o := macieRichWorld(t)
			o.orgAWS = regionalClient(g, macieHome, map[string]map[string][]awsResult{"us-east-1": tc.g})
			by := richBefore()
			maps.Copy(by["us-east-1"], tc.f)

			var out bytes.Buffer

			err := addMacieMembers(o, regionalClient(f, macieHome, by, macieCreateMember), ttyTerminal("tabp\n", &out))
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, out.String(), "project の名前")
			assert.Empty(t, f.writes())
			assert.Empty(t, g.writes())
			assertNoSecret(t, err, out.String(), f, g)
		})
	}

	t.Run("資格情報のアカウントの ID が一覧の security と違えば、委任管理者を読む前に止める", func(t *testing.T) {
		t.Parallel()

		f, g, o := macieRichWorld(t)
		maps.Copy(f.responses, callerResult(macieDevID, "arn:aws:sts::"+macieDevID+":assumed-role/x/s"))

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(o, regionalClient(f, macieHome, richBefore(), macieCreateMember), ttyTerminal("tabp\n", &out)), errPrecondition)
		assert.Empty(t, g.joined())
		assert.Empty(t, calledRegionsOf(f, getMacieSession))
		assert.Empty(t, f.writes())
	})

	for name, tc := range map[string]struct {
		members string
		line    string
	}{
		"期待するメンバーが一覧に無い状態":    {membersJSON(auditLA, "Enabled", macieDevID, "Weird"), "❌ " + macieHome + ": dev のメンバーの状態が Weird"},
		"宣言の外のアカウントが Enabled": {membersJSON(auditLA, "Enabled", "999999999999", "Enabled"), "❌ " + macieHome + ": 宣言の外のアカウントがメンバーとして Enabled"},
		"宣言の外のアカウントが一覧に無い状態":  {membersJSON(auditLA, "Enabled", "999999999999", "Weird"), "❌ " + macieHome + ": 宣言の外のアカウントがメンバーとして Weird"},
	} {
		t.Run(name+"なら、足す組が在っても打ち込みを求めずに書かない", func(t *testing.T) {
			t.Parallel()

			f, g, o := macieRichWorld(t)
			by := richBefore()
			by[macieHome][listMacieMembers] = []awsResult{ok(tc.members)}

			var out bytes.Buffer

			err := addMacieMembers(o, regionalClient(f, macieHome, by, macieCreateMember), ttyTerminal("tabp\n", &out))
			require.ErrorIs(t, err, errPrecondition)
			assert.Contains(t, out.String(), tc.line)
			assert.Contains(t, out.String(), "  足す: "+macieHome+": stg")
			assert.NotContains(t, out.String(), "project の名前")
			assert.Empty(t, f.writes())
			assertNoSecret(t, err, out.String(), f, g)
		})
	}

	t.Run("宣言の外のアカウントが EmailVerificationFailed なら、判定しない行を出して足す", func(t *testing.T) {
		t.Parallel()

		f, g, o := macieRichWorld(t)
		by := richBefore()
		by[macieHome][listMacieMembers] = []awsResult{ok(membersJSON(auditLA, "Enabled", "999999999999", "EmailVerificationFailed"))}

		var out bytes.Buffer

		require.NoError(t, addMacieMembers(o, regionalClient(f, macieHome, by, macieCreateMember), ttyTerminal("tabp\n", &out)))
		assert.Contains(t, out.String(), "  判定しない: "+macieHome+": 宣言の外のアカウントが EmailVerificationFailed")
		assert.Len(t, macieWrites(t, f), 4)
		assert.Empty(t, g.writes())
	})

	t.Run("足した後に1組が Paused なら、その組を ❌ にして errNG", func(t *testing.T) {
		t.Parallel()

		f, _, o := macieRichWorld(t)
		by := richBefore()
		by["us-east-1"][listMacieMembers] = append(by["us-east-1"][listMacieMembers], ok(membersJSON(auditLA, "Enabled", macieDevID, "Enabled", macieStgID, "Paused")))

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(o, regionalClient(f, macieHome, by, macieCreateMember), ttyTerminal("tabp\n", &out)), errNG)
		assert.Contains(t, out.String(), "❌ 足した後: us-east-1: stg のメンバーの状態が Paused")
		assert.Contains(t, out.String(), "✅ 足した後: "+macieHome+": stg のメンバーの状態が Enabled")
	})

	t.Run("2つ目の書き込みだけが失敗すれば、足した組・失敗した組・残りの組を出し、後を書かずに errNG", func(t *testing.T) {
		t.Parallel()

		f, _, o := macieRichWorld(t)
		by := richBefore()
		by[macieHome][macieCreateMember] = []awsResult{ok(`{}`), fail(t, "An error occurred (ValidationException) when calling the CreateMember operation: "+macieStgEmail)}
		by[macieHome][listMacieMembers] = append(by[macieHome][listMacieMembers], ok(membersJSON(auditLA, "Enabled", macieDevID, "Enabled")))
		by["us-east-1"][listMacieMembers] = append(by["us-east-1"][listMacieMembers], ok(membersJSON(macieDevID, "Enabled")))

		var out bytes.Buffer

		err := addMacieMembers(o, regionalClient(f, macieHome, by, macieCreateMember), ttyTerminal("tabp\n", &out))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "✅ "+macieHome+": dev を足した")
		assert.Contains(t, out.String(), "❌ "+macieHome+": stg を足せない（aws macie2 create-member: ValidationException")
		assert.Contains(t, out.String(), "  残り: us-east-1: log-archive")
		assert.Contains(t, out.String(), "  残り: us-east-1: stg")
		assert.Len(t, macieWrites(t, f), 2)
		assertNoSecret(t, err, out.String(), f)
	})

	interruptCases := map[string]struct {
		before bool
		result func(t *testing.T) awsResult
		want   string
	}{
		"起動の前の中断":      {before: true, want: "書き込む前に止めました"},
		"AWS の成功の後の中断": {result: func(*testing.T) awsResult { return ok(`{}`) }, want: "書き込みは終わっています"},
		"中断と書き込みの失敗が重なる": {result: func(t *testing.T) awsResult {
			return fail(t, "An error occurred (ValidationException) when calling the CreateMember operation: "+macieDevEmail+" "+macieMarker)
		}, want: "登録の結果は未確定です"},
	}

	for name, tc := range interruptCases {
		t.Run(name+"なら errInterrupted で、メールをどこにも出さない", func(t *testing.T) {
			t.Parallel()

			f, g, o := macieRichWorld(t)
			c := regionalClient(f, macieHome, richBefore(), macieCreateMember)

			var sig chan<- os.Signal

			c.notify = func(ch chan<- os.Signal) func() {
				sig = ch
				if tc.before {
					ch <- syscall.SIGINT
				}

				return func() {}
			}

			inner := c.aws
			c.aws = func(args ...string) awsResult {
				r := inner(args...)
				if !tc.before && strings.HasPrefix(strings.Join(args, " "), macieCreateMember) {
					sig <- syscall.SIGINT

					return tc.result(t)
				}

				return r
			}

			var out bytes.Buffer

			err := addMacieMembers(o, c, ttyTerminal("tabp\n", &out))
			require.ErrorIs(t, err, errInterrupted)
			assert.Contains(t, err.Error(), tc.want)
			assertNoSecret(t, err, out.String(), f, g)
		})
	}

	t.Run("宣言が読めても aws の集合が無ければ、Macie と組織を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		files := macieFiles()
		files[path.Join(testUsecase, macieFile)] = strings.Replace(macieTF, "used_by_partition", "by_partition", 1)
		files[abRegionsPath] = "output \"by_partition\" {\n\tvalue = {\n\t\taws-cn = toset([\"cn-north-1\"])\n\t}\n}\n"
		o := macieMembersOptions(g)
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(o, testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)), errDeclShape)
		assert.Empty(t, g.joined())
		assert.False(t, slices.ContainsFunc(f.joined(), func(s string) bool { return strings.HasPrefix(s, "macie2 ") }))
		assert.Empty(t, f.writes())
	})
}

func checkMacieRegionalCases(t *testing.T) {
	t.Helper()

	all := []string{"ap-northeast-1", "us-east-1"}

	for name, tc := range map[string]struct {
		by   map[string][]awsResult
		line string
	}{
		"後のリージョンの1組が Paused":           {map[string][]awsResult{getMacieMemberDev: {ok(`{"relationshipStatus":"Paused"}`)}}, "❌ us-east-1: dev のメンバーの状態が Paused"},
		"後のリージョンの1組を読めない":              {map[string][]awsResult{getMacieMemberDev: {fail(t, "An error occurred (ResourceNotFoundException) when calling the GetMember operation: x")}}, "❌ us-east-1: dev のメンバーの状態を読めない"},
		"後のリージョンの session を読めない":       {map[string][]awsResult{getMacieSession: {fail(t, "An error occurred (AccessDeniedException) when calling the GetMacieSession operation: x")}}, "❌ us-east-1: security の Macie の session を読めない"},
		"後のリージョンの組織の設定を読めない":           {map[string][]awsResult{describeMacieOrgConfig: {fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganizationConfiguration operation: x")}}, "❌ us-east-1: 組織の設定を読めない"},
		"後のリージョンの自動の検出を読めない":           {map[string][]awsResult{getAutomatedDiscovery: {fail(t, "An error occurred (AccessDeniedException) when calling the GetAutomatedDiscoveryConfiguration operation: x")}}, "❌ us-east-1: 自動の機微データ検出の設定を読めない"},
		"後のリージョンの自動の検出の status が null": {map[string][]awsResult{getAutomatedDiscovery: {ok(`{"status":null}`)}}, "❌ us-east-1: 自動の機微データ検出の設定を読めない"},
		"後のリージョンの自動の検出が DISABLED":      {map[string][]awsResult{getAutomatedDiscovery: {ok(`{"status":"DISABLED","autoEnableOrganizationMembers":"ALL"}`)}}, "❌ us-east-1: 自動の機微データ検出が DISABLED で、メンバーへの自動の有効化が ALL"},
		"後のリージョンの自動の有効化が NONE":         {map[string][]awsResult{getAutomatedDiscovery: {ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"NONE"}`)}}, "❌ us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NONE"},
	} {
		t.Run(name+"なら、その行だけが ❌ で errNG になり、すべての組を読む", func(t *testing.T) {
			t.Parallel()

			f := macieWorld(t)

			var out bytes.Buffer

			c := regionalClient(f, testRegion, map[string]map[string][]awsResult{"us-east-1": tc.by})
			require.ErrorIs(t, checkMacie(macieOptions(), c, &out), errNG)
			assert.Contains(t, out.String(), tc.line)
			assert.Equal(t, 1, strings.Count(out.String(), "❌"))

			for _, op := range []string{getMacieSession, describeMacieOrgConfig, getMacieMemberLA, getMacieMemberDev, getAutomatedDiscovery} {
				assert.Equal(t, all, calledRegionsOf(f, op), op)
			}
		})
	}

	for name, tc := range map[string]struct {
		bad, good string
	}{
		"先頭の ap-northeast-1 だけ": {"ap-northeast-1", "us-east-1"},
		"後の us-east-1 だけ":       {"us-east-1", "ap-northeast-1"},
	} {
		t.Run(name+"の自動の有効化が NONE なら、自動の検出の行はリージョンごとに1行で、そこだけが ❌ になる", func(t *testing.T) {
			t.Parallel()

			f := macieWorld(t)
			by := map[string]map[string][]awsResult{tc.bad: {getAutomatedDiscovery: {ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"NONE"}`)}}}

			var out bytes.Buffer

			require.ErrorIs(t, checkMacie(macieOptions(), regionalClient(f, testRegion, by), &out), errNG)

			lines := strings.Split(out.String(), "\n")
			discovery := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.Contains(l, "自動の機微データ検出") })
			assert.ElementsMatch(t, []string{
				"❌ " + tc.bad + ": 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NONE",
				"✅ " + tc.good + ": 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL",
			}, discovery)
			assert.Equal(t, 1, strings.Count(out.String(), "❌"))
		})
	}

	t.Run("自動の検出が一覧に無い値なら、その値を出して ❌ にする", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		f.responses[getAutomatedDiscovery] = ok(`{"status":"SOMETHING_NEW","autoEnableOrganizationMembers":"ALL"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: 自動の機微データ検出が SOMETHING_NEW で、メンバーへの自動の有効化が ALL")
	})

	t.Run("メンバーの行は、Enabled には足す入口を添えず、Enabled でない行と読めない行に添える", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		by := map[string]map[string][]awsResult{"us-east-1": {
			getMacieMemberLA:  {ok(`{"relationshipStatus":"Paused"}`)},
			getMacieMemberDev: {fail(t, "An error occurred (ResourceNotFoundException) when calling the GetMember operation: x")},
		}}

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), regionalClient(f, testRegion, by), &out), errNG)

		var lines []string

		for line := range strings.SplitSeq(out.String(), "\n") {
			if strings.Contains(line, "のメンバーの状態") {
				lines = append(lines, line)
			}
		}

		assert.Equal(t, []string{
			"✅ ap-northeast-1: dev のメンバーの状態が Enabled",
			"✅ ap-northeast-1: log-archive のメンバーの状態が Enabled",
			"❌ us-east-1: dev のメンバーの状態を読めない（aws 読み取り: ResourceNotFoundException（GetMember）: aws の呼び出しが失敗しました）。メンバーでなければ make setup-security-tooling-macie-members で足す",
			"❌ us-east-1: log-archive のメンバーの状態が Paused。メンバーでなければ make setup-security-tooling-macie-members で足す",
		}, lines)
	})

	t.Run("宣言が読めても aws の集合が無ければ、Macie を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		files := macieFiles()
		files[path.Join(testUsecase, macieFile)] = strings.Replace(macieTF, "used_by_partition", "by_partition", 1)
		files[abRegionsPath] = "output \"by_partition\" {\n\tvalue = {\n\t\taws-cn = toset([\"cn-north-1\"])\n\t}\n}\n"
		o := macieOptions()
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(o, testClient(f), &out), errDeclShape)
		assert.False(t, slices.ContainsFunc(f.joined(), func(s string) bool { return strings.HasPrefix(s, "macie2 ") }))
		assert.Empty(t, f.writes())
	})
}
