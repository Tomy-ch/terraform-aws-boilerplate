package main

import (
	"bytes"
	"maps"
	"os"
	"path"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	listMacieAdmins  = "macie2 list-organization-admin-accounts"
	listMacieMembers = "macie2 list-members --only-associated false"
	macieSecurityID  = "333333333333"
	macieDevID       = "444444444444"
	macieLAEmail     = "la-secret@example.org"
	macieDevEmail    = "dev-secret@example.org"
)

var macieMemberIDs = map[string]string{"log-archive": auditLA, "dev": macieDevID}

func ttyTerminal(input string, out *bytes.Buffer) *terminal {
	return newTerminal(strings.NewReader(input), out, true)
}

func macieAccountsJSON() string {
	return `{"Accounts":[` +
		`{"Id":"` + auditAdmin + `","Name":"tabp-admin","Email":"admin@example.org","State":"ACTIVE"},` +
		`{"Id":"` + auditLA + `","Name":"tabp-log-archive","Email":"` + macieLAEmail + `","State":"ACTIVE"},` +
		`{"Id":"` + macieSecurityID + `","Name":"tabp-security","Email":"sec@example.org","State":"ACTIVE"},` +
		`{"Id":"` + macieDevID + `","Name":"tabp-dev","Email":"` + macieDevEmail + `","State":"ACTIVE"}]}`
}

// macieMembersWorld は、security の資格情報（f）と管理アカウントの資格情報（g）で、どのリージョンでも、委任管理者が ENABLED の
// security で、security の session が ENABLED で、メンバーが1つも無い世界。
func macieMembersWorld(t *testing.T) (*fakeAWS, *fakeAWS) {
	t.Helper()

	f := newFakeAWS(t, map[string]awsResult{
		getAccountInfo:         ok(okSecurityInfo),
		describeOrg:            orgOf(auditOrgID),
		accountIDsParam:        accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"`+macieSecurityID+`","dev":"`+macieDevID+`"}`),
		getMacieSession:        ok(`{"status":"ENABLED"}`),
		listMacieMembers:       ok(`{"members":[]}`),
		describeMacieOrgConfig: ok(`{"autoEnable":true}`),
		macieCreateMember:      ok(`{"arn":"arn:aws:macie2:ap-northeast-1:` + macieSecurityID + `:member/x"}`),
	})

	g := newFakeAWS(t, map[string]awsResult{
		describeOrg:     orgOf(auditOrgID),
		listOrgAccts:    ok(macieAccountsJSON()),
		listMacieAdmins: ok(`{"adminAccounts":[{"accountId":"` + macieSecurityID + `","status":"ENABLED"}]}`),
	})
	maps.Copy(g.responses, callerResult(auditAdmin, "arn:aws:sts::"+auditAdmin+":assumed-role/tabp-admin/s"))
	maps.Copy(f.responses, callerResult(macieSecurityID, "arn:aws:sts::"+macieSecurityID+":assumed-role/tabp-security-break-glass/s"))

	return f, g
}

func macieMembersOptions(g *fakeAWS) options {
	o := macieOptions()
	o.orgAWS = testClient(g)

	return o
}

// enabledAfterWrite は、create-member の後の list-members を、すべて Enabled にする。
func enabledAfterWrite(f *fakeAWS) {
	f.onWrite(macieCreateMember, map[string]awsResult{
		listMacieMembers: ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"},{"accountId":"` + macieDevID + `","relationshipStatus":"Enabled"}]}`),
	})
}

func Test_macieMemberEmails(t *testing.T) {
	t.Parallel()

	t.Run("メンバーの env ごとのメールを、組織の一覧から読む", func(t *testing.T) {
		t.Parallel()

		_, g := macieMembersWorld(t)

		got, err := macieMemberEmails(macieMembersOptions(g), macieMemberIDs)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"log-archive": macieLAEmail, "dev": macieDevEmail}, got)
	})

	for name, tc := range map[string]struct {
		accounts string
		want     error
	}{
		"アカウントが一覧に無い": {strings.Replace(macieAccountsJSON(), macieDevID, "555555555555", 1), errPrecondition},
		"名前が違う":       {strings.Replace(macieAccountsJSON(), "tabp-dev", "tabp-other", 1), errPrecondition},
		"ACTIVE でない":  {strings.Replace(macieAccountsJSON(), `"Email":"`+macieDevEmail+`","State":"ACTIVE"`, `"Email":"`+macieDevEmail+`","State":"SUSPENDED"`, 1), errPrecondition},
		"メールが無い":      {strings.Replace(macieAccountsJSON(), macieDevEmail, "", 1), errPrecondition},
		"一覧が0件":       {`{"Accounts":[]}`, errAWSResponse},
	} {
		t.Run(name+"なら書かずに止める", func(t *testing.T) {
			t.Parallel()

			_, g := macieMembersWorld(t)
			g.responses[listOrgAccts] = ok(tc.accounts)

			_, err := macieMemberEmails(macieMembersOptions(g), macieMemberIDs)
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), macieDevEmail)
		})
	}

	t.Run("-org-profile が管理アカウントでなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, g := macieMembersWorld(t)
		maps.Copy(g.responses, callerResult(macieSecurityID, "arn:aws:sts::"+macieSecurityID+":assumed-role/x/s"))

		_, err := macieMemberEmails(macieMembersOptions(g), macieMemberIDs)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, calledRegionsOf(g, listOrgAccts))
	})

	t.Run("-org-profile の partition が aws でなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, g := macieMembersWorld(t)
		maps.Copy(g.responses, callerResult(auditAdmin, "arn:aws-cn:sts::"+auditAdmin+":assumed-role/tabp-admin/s"))

		_, err := macieMemberEmails(macieMembersOptions(g), macieMemberIDs)
		require.ErrorIs(t, err, errPrecondition)
	})
}

func Test_requireMacieAdmin(t *testing.T) {
	t.Parallel()

	t.Run("委任管理者が ENABLED の security の1つなら通す", func(t *testing.T) {
		t.Parallel()

		_, g := macieMembersWorld(t)
		require.NoError(t, requireMacieAdmin(testClient(g), "us-east-1", macieSecurityID))
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(g, listMacieAdmins))
	})

	for name, tc := range map[string]struct {
		resp string
		want error
	}{
		"委任管理者が無い":          {`{"adminAccounts":[]}`, errPrecondition},
		"委任管理者が別のアカウント":     {`{"adminAccounts":[{"accountId":"` + macieDevID + `","status":"ENABLED"}]}`, errPrecondition},
		"委任管理者が無効になりつつある":   {`{"adminAccounts":[{"accountId":"` + macieSecurityID + `","status":"DISABLING_IN_PROGRESS"}]}`, errPrecondition},
		"adminAccounts が無い": {`{}`, errAWSResponse},
	} {
		t.Run(name+"なら止める", func(t *testing.T) {
			t.Parallel()

			_, g := macieMembersWorld(t)
			g.responses[listMacieAdmins] = ok(tc.resp)

			require.ErrorIs(t, requireMacieAdmin(testClient(g), "us-east-1", macieSecurityID), tc.want)
		})
	}

	t.Run("読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, g := macieMembersWorld(t)
		g.responses[listMacieAdmins] = fail(t, "An error occurred (AccessDeniedException) when calling the ListOrganizationAdminAccounts operation: x")

		require.ErrorIs(t, requireMacieAdmin(testClient(g), "us-east-1", macieSecurityID), errAWSFailed)
	})
}

func Test_readMacieMemberList(t *testing.T) {
	t.Parallel()

	t.Run("指定のリージョンの、ID から関係の状態への対応を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listMacieMembers: ok(`{"members":[{"accountId":"` + auditLA + `","email":"` + macieLAEmail + `","relationshipStatus":"Paused"}]}`)})

		got, err := readMacieMemberList(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{auditLA: "Paused"}, got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, listMacieMembers))
	})

	for name, resp := range map[string]string{
		"members が無い":            `{}`,
		"accountId が ID の形でない":   `{"members":[{"accountId":"x","relationshipStatus":"Enabled"}]}`,
		"relationshipStatus が無い": `{"members":[{"accountId":"` + auditLA + `"}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{listMacieMembers: ok(resp)})

			_, err := readMacieMemberList(testClient(f), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_planMacieMembers(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		current map[string]string
		want    macieRegionPlan
	}{
		"メンバーが無ければ、すべてを足す":   {map[string]string{}, macieRegionPlan{region: "r", add: []string{"dev", "log-archive"}}},
		"Enabled は済みにして足さない": {map[string]string{auditLA: "Enabled"}, macieRegionPlan{region: "r", add: []string{"dev"}, done: []string{"log-archive"}}},
		"期待するメンバーが Removed なら足さない": {map[string]string{auditLA: "Removed"}, macieRegionPlan{region: "r", add: []string{"dev"},
			problems: []string{"r: log-archive のメンバーの状態が Removed（足さない。状態を読んでから決める）"}}},
		"期待するメンバーが Paused なら足さない": {map[string]string{macieDevID: "Paused", auditLA: "Enabled"}, macieRegionPlan{region: "r", done: []string{"log-archive"},
			problems: []string{"r: dev のメンバーの状態が Paused（足さない。状態を読んでから決める）"}}},
		"宣言の外のアカウントが Enabled なら問題にする": {map[string]string{"999999999999": "Enabled", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			problems: []string{"r: 宣言の外のアカウントがメンバーとして Enabled"}}},
		"宣言の外のアカウントが Invited なら問題にする": {map[string]string{"999999999999": "Invited", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			problems: []string{"r: 宣言の外のアカウントがメンバーとして Invited"}}},
		"宣言の外のアカウントが RegionDisabled なら問題にする": {map[string]string{"999999999999": "RegionDisabled", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			problems: []string{"r: 宣言の外のアカウントがメンバーとして RegionDisabled"}}},
		"宣言の外のアカウントが一覧に無い状態なら問題にする": {map[string]string{"999999999999": "Unknown", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			problems: []string{"r: 宣言の外のアカウントがメンバーとして Unknown"}}},
		"宣言の外のアカウントが Resigned なら判定しない": {map[string]string{"999999999999": "Resigned", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			ignored: []string{"Resigned"}}},
		"宣言の外のアカウントが Removed なら判定しない": {map[string]string{"999999999999": "Removed", auditLA: "Enabled", macieDevID: "Enabled"}, macieRegionPlan{region: "r", done: []string{"dev", "log-archive"},
			ignored: []string{"Removed"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, planMacieMembers("r", macieMemberIDs, tc.current))
		})
	}
}

func Test_addMacieMembers(t *testing.T) {
	t.Parallel()

	t.Run("足りない組を打ち込みの後に足し、メールを引数と出力に載せず、読み直して Enabled を確かめる", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		enabledAfterWrite(f)

		var out bytes.Buffer

		require.NoError(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)))

		for _, line := range []string{
			"  足す: ap-northeast-1: dev", "  足す: ap-northeast-1: log-archive", "  足す: us-east-1: dev", "  足す: us-east-1: log-archive",
			"✅ ap-northeast-1: dev を足した", "✅ us-east-1: log-archive を足した",
			"✅ 足した後: ap-northeast-1: dev のメンバーの状態が Enabled", "✅ 足した後: us-east-1: log-archive のメンバーの状態が Enabled",
		} {
			assert.Contains(t, out.String(), line)
		}

		assert.Equal(t, []string{macieCreateMember, macieCreateMember, macieCreateMember, macieCreateMember}, f.writes())
		assert.ElementsMatch(t, []string{
			`{"account":{"accountId":"` + macieDevID + `","email":"` + macieDevEmail + `"}}`,
			`{"account":{"accountId":"` + auditLA + `","email":"` + macieLAEmail + `"}}`,
			`{"account":{"accountId":"` + macieDevID + `","email":"` + macieDevEmail + `"}}`,
			`{"account":{"accountId":"` + auditLA + `","email":"` + macieLAEmail + `"}}`,
		}, f.secrets)

		for _, email := range []string{macieLAEmail, macieDevEmail} {
			assert.NotContains(t, strings.Join(f.joined(), " "), email)
			assert.NotContains(t, strings.Join(g.joined(), " "), email)
			assert.NotContains(t, out.String(), email)
		}

		assert.Empty(t, g.writes())
	})

	t.Run("すべて Enabled なら、打ち込みも書き込みもせずに通す", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		f.responses[listMacieMembers] = ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"},{"accountId":"` + macieDevID + `","relationshipStatus":"Enabled"}]}`)

		var out bytes.Buffer

		require.NoError(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("", &out)))
		assert.Contains(t, out.String(), "  済み: us-east-1: dev（Enabled）")
		assert.Contains(t, out.String(), "✅ すべてのメンバーが Enabled です。足すものはありません")
		assert.Empty(t, f.writes())
	})

	t.Run("一部が Enabled なら、その組を足さない", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		f.responses[listMacieMembers] = ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"}]}`)
		enabledAfterWrite(f)

		var out bytes.Buffer

		require.NoError(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)))
		assert.Equal(t, []string{
			`{"account":{"accountId":"` + macieDevID + `","email":"` + macieDevEmail + `"}}`,
			`{"account":{"accountId":"` + macieDevID + `","email":"` + macieDevEmail + `"}}`,
		}, f.secrets)
	})

	t.Run("期待しない状態のメンバーが在れば、打ち込みを求めずに書かず errPrecondition", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		f.responses[listMacieMembers] = ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Removed"}]}`)

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)), errPrecondition)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: log-archive のメンバーの状態が Removed")
		assert.NotContains(t, out.String(), "project の名前")
		assert.Empty(t, f.writes())
	})

	t.Run("打ち込みが project の名前と違えば書かない", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("other\n", &out)), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	for name, mutate := range map[string]func(f, g *fakeAWS){
		"資格情報が security でない": func(f, _ *fakeAWS) {
			f.responses[getAccountInfo] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)
		},
		"一覧に security が無い": func(f, _ *fakeAWS) {
			f.responses[accountIDsParam] = accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`)
		},
		"一覧に security のほかが無い": func(f, _ *fakeAWS) {
			f.responses[accountIDsParam] = accountIDsOf(t, `{"security":"`+macieSecurityID+`"}`)
		},
		"メールが無い": func(_, g *fakeAWS) {
			g.responses[listOrgAccts] = ok(strings.Replace(macieAccountsJSON(), macieDevEmail, "", 1))
		},
		"委任管理者が security でない": func(_, g *fakeAWS) {
			g.responses[listMacieAdmins] = ok(`{"adminAccounts":[{"accountId":"` + macieDevID + `","status":"ENABLED"}]}`)
		},
		"security の session が PAUSED": func(f, _ *fakeAWS) { f.responses[getMacieSession] = ok(`{"status":"PAUSED"}`) },
		"資格情報のアカウントが一覧の security でない": func(f, _ *fakeAWS) {
			maps.Copy(f.responses, callerResult(macieDevID, "arn:aws:sts::"+macieDevID+":assumed-role/x/s"))
		},
		"組織の設定の autoEnable が false": func(f, _ *fakeAWS) { f.responses[describeMacieOrgConfig] = ok(`{"autoEnable":false}`) },
		"組織の設定を読めない": func(f, _ *fakeAWS) {
			f.responses[describeMacieOrgConfig] = fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganizationConfiguration operation: x")
		},
		"security の session を読めない": func(f, _ *fakeAWS) {
			f.responses[getMacieSession] = fail(t, "An error occurred (AccessDeniedException) when calling the GetMacieSession operation: x")
		},
		"メンバーの一覧を読めない": func(f, _ *fakeAWS) {
			f.responses[listMacieMembers] = fail(t, "An error occurred (AccessDeniedException) when calling the ListMembers operation: x")
		},
	} {
		t.Run(name+"なら書かずに非ゼロで止める", func(t *testing.T) {
			t.Parallel()

			f, g := macieMembersWorld(t)
			mutate(f, g)

			var out bytes.Buffer

			require.Error(t, addMacieMembers(macieMembersOptions(g), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)))
			assert.Empty(t, f.writes())
			assert.NotContains(t, out.String(), "project の名前")
		})
	}

	t.Run("宣言が読めなければ、Macie と組織を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f, g := macieMembersWorld(t)
		files := macieFiles()
		files[path.Join(testUsecase, "internal/macie", macieModuleMain)] = "locals {}\n"
		o := macieMembersOptions(g)
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, addMacieMembers(o, testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out)), errDeclShape)
		assert.Empty(t, g.joined())
		assert.Empty(t, f.writes())
	})

	addMacieMembersRegionalCases(t)
}

func Test_applyMacieMembers(t *testing.T) {
	t.Parallel()

	plans := []macieRegionPlan{{region: "us-east-1", add: []string{"dev"}, done: []string{"log-archive"}, ignored: []string{"Removed"}}}
	emails := map[string]string{"log-archive": macieLAEmail, "dev": macieDevEmail}

	t.Run("差分と判定しない行を出し、打ち込みの後に足して読み直す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			macieCreateMember: ok(`{}`),
			listMacieMembers:  ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"},{"accountId":"` + macieDevID + `","relationshipStatus":"Enabled"}]}`),
		})

		var out bytes.Buffer

		require.NoError(t, applyMacieMembers(macieOptions(), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out), plans, macieMemberIDs, emails, []string{"us-east-1"}))
		assert.Contains(t, out.String(), "Macie のメンバー（security のアカウント、us-east-1）")
		assert.Contains(t, out.String(), "  判定しない: us-east-1: 宣言の外のアカウントが Removed")
		assert.Contains(t, out.String(), "「足す」の 1 組を、Macie のメンバーに足します")
		assert.Contains(t, out.String(), "✅ 足した後: us-east-1: dev のメンバーの状態が Enabled")
	})

	t.Run("読み直して Enabled でない組が在れば errNG", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			macieCreateMember: ok(`{}`),
			listMacieMembers:  ok(`{"members":[{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"}]}`),
		})

		var out bytes.Buffer

		require.ErrorIs(t, applyMacieMembers(macieOptions(), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out), plans, macieMemberIDs, emails, []string{"us-east-1"}), errNG)
		assert.Contains(t, out.String(), "❌ 足した後: us-east-1: dev がメンバーにない")
	})

	t.Run("足した後を読めなければ errNG", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			macieCreateMember: ok(`{}`),
			listMacieMembers:  fail(t, "An error occurred (ThrottlingException) when calling the ListMembers operation: x"),
		})

		var out bytes.Buffer

		require.ErrorIs(t, applyMacieMembers(macieOptions(), testClient(f, macieCreateMember), ttyTerminal("tabp\n", &out), plans, macieMemberIDs, emails, []string{"us-east-1"}), errNG)
		assert.Contains(t, out.String(), "❌ us-east-1: 足した後を読めない")
	})

	t.Run("端末でなければ書かない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)

		var out bytes.Buffer

		t2 := newTerminal(strings.NewReader("tabp\n"), &out, false)
		require.Error(t, applyMacieMembers(macieOptions(), testClient(f, macieCreateMember), t2, plans, macieMemberIDs, emails, []string{"us-east-1"}))
		assert.Empty(t, f.writes())
	})
}

func Test_createMacieMembers(t *testing.T) {
	t.Parallel()

	plans := []macieRegionPlan{
		{region: "ap-northeast-1", add: []string{"dev", "log-archive"}},
		{region: "us-east-1", add: []string{"dev"}},
	}
	emails := map[string]string{"log-archive": macieLAEmail, "dev": macieDevEmail}

	t.Run("足す組を順に足す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{macieCreateMember: ok(`{}`)})

		var out bytes.Buffer

		r := newReport(&out, "t")
		require.NoError(t, createMacieMembers(testClient(f, macieCreateMember), r, plans, macieMemberIDs, emails))
		require.NoError(t, r.result())
		assert.Len(t, f.secrets, 3)
		assert.Equal(t, []string{"ap-northeast-1", "ap-northeast-1", "us-east-1"}, []string{f.calls[0][len(f.calls[0])-1], f.calls[1][len(f.calls[1])-1], f.calls[2][len(f.calls[2])-1]})
	})

	t.Run("失敗したら止め、残りの組を出し、メールを出さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		f.seq = map[string][]awsResult{macieCreateMember: {
			ok(`{}`),
			fail(t, "An error occurred (ValidationException) when calling the CreateMember operation: "+macieLAEmail+" is invalid"),
		}}

		var out bytes.Buffer

		r := newReport(&out, "t")
		require.NoError(t, createMacieMembers(testClient(f, macieCreateMember), r, plans, macieMemberIDs, emails))
		require.ErrorIs(t, r.result(), errNG)
		assert.Contains(t, out.String(), "✅ ap-northeast-1: dev を足した")
		assert.Contains(t, out.String(), "❌ ap-northeast-1: log-archive を足せない（aws macie2 create-member: ValidationException")
		assert.Contains(t, out.String(), "  残り: us-east-1: dev")
		assert.NotContains(t, out.String(), macieLAEmail)
		assert.Len(t, f.calls, 2)
	})

	t.Run("中断のシグナルを受ければ、残りを足さずに errInterrupted を返す", func(t *testing.T) {
		t.Parallel()

		calls := 0
		c := &client{region: testRegion, writes: []string{macieCreateMember}}
		c.notify = func(ch chan<- os.Signal) func() { ch <- syscall.SIGINT; return func() {} }
		c.aws = func(...string) awsResult { calls++; return ok("{}") }

		var out bytes.Buffer

		require.ErrorIs(t, createMacieMembers(c, newReport(&out, "t"), plans, macieMemberIDs, emails), errInterrupted)
		assert.Zero(t, calls)
	})

	t.Run("中断と書き込みの失敗が重なれば、stderr の本文を返さずに、結果が未確定であることを返す", func(t *testing.T) {
		t.Parallel()

		var sig chan<- os.Signal

		c := &client{region: testRegion, writes: []string{macieCreateMember}}
		c.notify = func(ch chan<- os.Signal) func() { sig = ch; return func() {} }
		c.aws = func(...string) awsResult {
			sig <- syscall.SIGINT

			return fail(t, "An error occurred (ValidationException) when calling the CreateMember operation: "+macieDevEmail+" is invalid")
		}

		var out bytes.Buffer

		err := createMacieMembers(c, newReport(&out, "t"), plans, macieMemberIDs, emails)
		require.ErrorIs(t, err, errInterrupted)
		assert.NotErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "ap-northeast-1: dev の登録の結果は未確定です")
		assert.NotContains(t, err.Error(), macieDevEmail)
		assert.NotContains(t, out.String(), macieDevEmail)
	})

	t.Run("一覧に無い書き込みの client なら、起動せずに errNG", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)

		var out bytes.Buffer

		r := newReport(&out, "t")
		require.NoError(t, createMacieMembers(testClient(f), r, plans, macieMemberIDs, emails))
		require.ErrorIs(t, r.result(), errNG)
		assert.Empty(t, f.calls)
	})
}

// macieMembersRunWorld は、run から起動したときの世界。管理アカウントの資格情報の読み取りは -org-profile を付けて引く。
func macieMembersRunWorld(t *testing.T) *fakeAWS {
	t.Helper()

	f, g := macieMembersWorld(t)
	for k, v := range g.responses {
		f.responses[k+" --profile "+icOrgProfile] = v
	}

	maps.Copy(f.responses, callerResult(macieSecurityID, "arn:aws:sts::"+macieSecurityID+":assumed-role/tabp-security-break-glass/s"))
	enabledAfterWrite(f)

	return f
}
