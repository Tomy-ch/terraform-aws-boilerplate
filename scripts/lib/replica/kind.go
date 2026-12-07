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

// Identity は、複製の資源をこの run のものと見分ける方法。
type Identity int

const (
	// ByName は、名前の形で見分ける種類。
	ByName Identity = iota + 1
	// ByID は、作成の時点で ID が決まる種類。usecase と run の tag と、記録の ID で見分ける。
	ByID
)

// EmptyList は、絞る前の一覧が0件の応答の読み方。零値は表の誤り。
type EmptyList int

const (
	// MustNotBeEmpty は、絞る前の一覧が0件なら列挙が壊れていると読む種類。
	MustNotBeEmpty EmptyList = iota + 1
	// MayBeEmpty は、絞る前の一覧が0件でありうる種類。
	MayBeEmpty
)

// Kind は、複製の資源の種類です。
type Kind struct {
	// Name は公開の語（publicdiag の resource の欄）。
	Name     string
	Identity Identity
	// Deletes は、宣言の delete に書ける消し方。
	Deletes []string
	Empty   EmptyList
	// UsesKey は、この種類の資源が複製の鍵を使いうるか（鍵の削除の予約の前に、残りが無いことを確かめる種類）。
	UsesKey bool
	// lead は、名前で見分ける種類の、名前の頭の固定の字面（alias の `alias/`）。
	lead string
	// form は、名前で見分ける種類の、1つの名前の正規表現（^ と $ を除く）。引数はどれも正規表現の断片。
	form func(project, names, region string) string
}

var kinds = []Kind{
	{
		Name: "s3-bucket", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone}, Empty: MustNotBeEmpty, UsesKey: true,
		form: func(project, names, region string) string {
			return project + `-` + names + `-[0-9]{12}-` + region + `-an`
		},
	},
	{Name: "kms-key", Identity: ByID, Deletes: []string{DeleteSchedule, DeleteNone}, Empty: MustNotBeEmpty},
	{
		Name: "kms-alias", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone}, Empty: MustNotBeEmpty, lead: "alias/",
		form: func(project, names, _ string) string { return `alias/` + project + `-` + names },
	},
	{
		Name: "iam-role", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone}, Empty: MustNotBeEmpty,
		form: func(project, names, _ string) string { return project + `-` + names },
	},
}

// Kinds は、種類の表を、公開の行に並べる順で返します。
func Kinds() []Kind {
	return slices.Clone(kinds)
}

// LookupKind は、公開の語が name の種類を返します。
func LookupKind(name string) (Kind, bool) {
	i := slices.IndexFunc(kinds, func(k Kind) bool { return k.Name == name })
	if i < 0 {
		return Kind{}, false
	}

	return kinds[i], true
}

// Form は、名前で見分ける種類の、複製の名前の形を返します。projectPattern は複製の project の正規表現の断片、names は
// `<複製の project>-` の後ろ（字面）、region は字面。names が空か、ID で見分ける種類なら nil を返す。
func (k Kind) Form(projectPattern string, names []string, region string) *regexp.Regexp {
	if k.form == nil || len(names) == 0 {
		return nil
	}

	quoted := make([]string, 0, len(names))
	for _, n := range names {
		quoted = append(quoted, regexp.QuoteMeta(n))
	}

	return regexp.MustCompile(`^` + k.form(projectPattern, `(?:`+strings.Join(quoted, "|")+`)`, regexp.QuoteMeta(region)) + `$`)
}

// Lead は、名前で見分ける種類の、project に当たる語で始まる名前の頭（alias は `alias/<project>`、ほかは `<project>`）を
// 返します。project には、複製の接頭辞か、1つの run の project を渡す。
func (k Kind) Lead(project string) string {
	return k.lead + project
}
