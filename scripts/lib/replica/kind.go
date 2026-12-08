// Package replica は、実環境テストの複製（ADR-0401 決定14）を、usecase ごとの期待残存の宣言から読むための、資源の種類の表と
// 宣言の形です。検証の driver（scripts/replica-test）と、余剰の作業ファイル（scripts/lib/leftover）が同じ表を読みます。
package replica

import (
	"regexp"
	"slices"
	"strings"
)

// 複製の所有の根拠にする tag の key。IAM の条件（deployment-identity/ADR-0201 決定24）と fixture の default_tags と同じ字面。
const (
	RunTagKey     = "tabp:run"
	UsecaseTagKey = "tabp:usecase"
)

// 宣言の delete に書ける消し方。
const (
	DeleteNuke     = "nuke"     // aws-nuke が消す
	DeleteSchedule = "schedule" // 掃除の driver が削除を予約する
	DeleteNone     = "none"     // 列挙して数えるが、消さない
)

// AccountRegionToken は、宣言の name に1つだけ書ける語。名前の中の `<アカウントの ID>-<region>-an`（Bucket の名前の後ろと同じ
// 並び）に当たる。書けるのは、種類の表が受ける種類（metric-alarm）だけ。
const AccountRegionToken = "{account-region}"

// Identity は、複製の資源をこの run のものと見分ける方法。
type Identity int

const (
	// ByName は、名前の形で見分ける種類。
	ByName Identity = iota + 1
	// ByKey は、KMS の鍵。作成の時点で ID が決まり、usecase と run の tag と、記録の ARN と ID で見分ける。宣言は keys を
	// 持ち、destroy の後の期待残存（削除待ちの状態と予定日の窓）を residue に書く。この3つは鍵だけの規則で、ほかの見分け方に広げない。
	ByKey
)

// Kind は、複製の資源の種類です。
type Kind struct {
	// Name は公開の語（publicdiag の resource の欄）。
	Name     string
	Identity Identity
	// Deletes は、宣言の delete に書ける消し方。
	Deletes []string
	// EmptyOK は、宣言の接頭辞で絞る前の一覧が空でありうる種類（sandbox に常駐の資源が在るとは言えない）。空の一覧を
	// 「残っていない」と数えてよいのは、同じ run の正の対照が、同じ列挙で宣言の数を見たときだけ。
	EmptyOK bool
	// Token は、宣言の name に AccountRegionToken を書ける種類。
	Token bool
	// lead は、名前で見分ける種類の、名前の頭の固定の字面（alias の `alias/`）。
	lead string
	// form は、名前で見分ける種類の、1つの名前の正規表現（^ と $ を除く）。引数はどれも正規表現の断片。
	form func(project, names, region string) string
}

var kinds = []Kind{
	{
		Name: "s3-bucket", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone},
		form: func(project, names, region string) string {
			return project + `-` + names + `-[0-9]{12}-` + region + `-an`
		},
	},
	{Name: "kms-key", Identity: ByKey, Deletes: []string{DeleteSchedule, DeleteNone}},
	{
		Name: "kms-alias", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone}, lead: "alias/",
		form: func(project, names, _ string) string { return `alias/` + project + `-` + names },
	},
	{
		Name: "iam-role", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone},
		form: func(project, names, _ string) string { return project + `-` + names },
	},
	{Name: "log-group", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm},
	{Name: "log-delivery-source", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm},
	{Name: "log-delivery-destination", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm},
	{Name: "metric-alarm", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, Token: true, form: plainForm},
	{Name: "cloudtrail-trail", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm},
}

func plainForm(project, names, _ string) string { return project + `-` + names }

// Kinds は、種類の表を、公開の行に並べる順で返します。返り値を書き換えても表は変わりません。
func Kinds() []Kind {
	out := make([]Kind, len(kinds))
	for i, k := range kinds {
		k.Deletes = slices.Clone(k.Deletes)
		out[i] = k
	}

	return out
}

// LookupKind は、公開の語が name の種類を返します。
func LookupKind(name string) (Kind, bool) {
	all := Kinds()

	i := slices.IndexFunc(all, func(k Kind) bool { return k.Name == name })
	if i < 0 {
		return Kind{}, false
	}

	return all[i], true
}

// Form は、名前で見分ける種類の、複製の名前の形を返します。projectPattern は複製の project の正規表現の断片、names は
// `<複製の project>-` の後ろ（字面。Token の種類は AccountRegionToken を1つ持てる）、region は字面。names が空か、名前で見分けない種類なら nil を返す。
func (k Kind) Form(projectPattern string, names []string, region string) *regexp.Regexp {
	if k.form == nil || len(names) == 0 {
		return nil
	}

	quoted := make([]string, 0, len(names))
	for _, n := range names {
		q := regexp.QuoteMeta(n)
		if k.Token {
			q = strings.Replace(q, regexp.QuoteMeta(AccountRegionToken), `[0-9]{12}-`+regexp.QuoteMeta(region)+`-an`, 1)
		}

		quoted = append(quoted, q)
	}

	return regexp.MustCompile(`^` + k.form(projectPattern, `(?:`+strings.Join(quoted, "|")+`)`, regexp.QuoteMeta(region)) + `$`)
}

// Lead は、名前で見分ける種類の、project に当たる語で始まる名前の頭（alias は `alias/<project>`、ほかは `<project>`）を
// 返します。project には、複製の接頭辞か、1つの run の project を渡す。
func (k Kind) Lead(project string) string {
	return k.lead + project
}
