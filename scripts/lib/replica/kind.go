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
// 並び）に当たる。書けるのは Kind.Token が true の種類だけ。
const AccountRegionToken = "{account-region}"

// Identity は、複製の資源をこの run のものと見分ける方法。
type Identity int

const (
	// ByName は、名前の形で見分ける種類。
	ByName Identity = iota + 1
	// ByKey は、KMS の鍵。作成の時点で ID が決まり、usecase と run の tag と、記録の ARN と ID で見分ける。宣言は keys を
	// 持ち、destroy の後の期待残存（削除待ちの状態と予定日の窓）を residue に書く。この3つは鍵だけの規則で、ほかの見分け方に広げない。
	ByKey
	// ByTaggedID は、名前を持たず、作成の時点で ID が決まる種類。記録の ID と、usecase と run の tag で見分ける。宣言は
	// id_outputs（ID を返す fixture の output の名前）を持つ。
	ByTaggedID
	// ByMembership は、fixture が output を持たない種類。宣言の数（count）と、記録の VPC への所属と、usecase と run の tag で
	// 見分ける。記録は ID を持たない。
	ByMembership
	// ByParent は、名前も tag も持たず、親（Kind.Parent の種類）の名前で見分ける種類（サービスが作る SNS の購読、rule の target）。宣言は、親の
	// 1つあたりの数（count）を持つ。記録は識別子を持たない。
	ByParent
)

// ExtraRegion は、宣言の要素の region に書ける、ただ1つの値（run の region のほかに資源を置く region。repository-wide/ADR-0208）。
const ExtraRegion = "us-east-1"

// Kind は、複製の資源の種類です。
type Kind struct {
	// Name は公開の語（publicdiag の resource の欄）。
	Name     string
	Identity Identity
	Deletes  []string
	// EmptyOK は、宣言の接頭辞で絞る前の一覧が空でありうる種類（sandbox に常駐の資源が在るとは言えない）。空の一覧を
	// 「残っていない」と数えてよいのは、同じ run の正の対照が、同じ列挙で宣言の数を見たときだけ。
	EmptyOK bool
	Token   bool
	// lead は、名前で見分ける種類の、名前の頭の固定の字面（alias の `alias/`）。
	lead string
	// form は、名前で見分ける種類の、1つの名前の正規表現（^ と $ を除く）。引数はどれも正規表現の断片。
	form func(project, names, region string) string
	// name は、名前で見分ける種類の、宣言の name の形。nil なら、種類に共通の形（namePattern）。
	name *regexp.Regexp
	// Member は、VPC への所属（vpc-id の filter）でも列挙する種類。宣言は vpc の宣言を要る。
	Member bool
	// idLead は、ID で見分ける種類（ByTaggedID・ByMembership）の、ID の頭の固定の字面（`vpc-` など）。
	idLead string
	// PerRegion は、宣言の要素（names・keys の1件）が region を書ける種類。書いた要素は ExtraRegion に、書かない要素は run の
	// region に在る。
	PerRegion bool
	// Place は、資源の置き場が run の region に依らず決まっている種類の、その region。宣言の要素は region を書けない。
	Place string
	// Parent は、親の名前で見分ける種類（ByParent）の、親の種類の公開の語。
	Parent string
}

var kinds = []Kind{
	{
		Name: "s3-bucket", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone},
		form: func(project, names, region string) string {
			return project + `-` + names + `-[0-9]{12}-` + region + `-an`
		},
	},
	{Name: "kms-key", Identity: ByKey, Deletes: []string{DeleteSchedule, DeleteNone}, PerRegion: true},
	{
		Name: "kms-alias", Identity: ByName, Deletes: []string{DeleteNuke, DeleteNone}, lead: "alias/", PerRegion: true,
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
	{Name: vpcKind, Identity: ByTaggedID, Deletes: []string{DeleteNone}, EmptyOK: true, idLead: "vpc-"},
	{Name: "subnet", Identity: ByTaggedID, Deletes: []string{DeleteNone}, EmptyOK: true, Member: true, idLead: "subnet-"},
	{Name: "route-table", Identity: ByTaggedID, Deletes: []string{DeleteNone}, EmptyOK: true, Member: true, idLead: "rtb-"},
	{Name: "security-group", Identity: ByTaggedID, Deletes: []string{DeleteNone}, EmptyOK: true, Member: true, idLead: "sg-"},
	{Name: "vpc-endpoint", Identity: ByMembership, Deletes: []string{DeleteNone}, EmptyOK: true, Member: true, idLead: "vpce-"},
	{Name: topicKind, Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, PerRegion: true},
	{Name: "iam-policy", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern},
	{Name: "scheduler-schedule-group", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, PerRegion: true},
	{Name: "scheduler-schedule", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, PerRegion: true},
	{Name: "chatbot-slack-channel", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, Place: "us-west-2"},
	{Name: "sns-subscription", Identity: ByParent, Deletes: []string{DeleteNone}, EmptyOK: true, Parent: topicKind},
	{Name: "ecr-repository", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: repositoryNamePattern},
	// Config の recorder と delivery channel は、region ごとに1つずつで、どの region でも同じ名前を持つ。
	{Name: "config-recorder", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, PerRegion: true},
	{Name: "config-delivery-channel", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern, PerRegion: true},
	// rule は既定の event bus のもの。target は rule の名前で見分ける（target は rule を消す前に外すので、rule の無い target は無い）。
	{Name: ruleKind, Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern},
	{Name: "events-target", Identity: ByParent, Deletes: []string{DeleteNone}, EmptyOK: true, Parent: ruleKind},
	{Name: "sqs-queue", Identity: ByName, Deletes: []string{DeleteNone}, EmptyOK: true, form: plainForm, name: flatNamePattern},
}

const (
	topicKind = "sns-topic"
	ruleKind  = "events-rule"
)

// vpcKind は、所属で列挙する種類（Kind.Member）の所属先の種類の公開の語。
const vpcKind = "vpc"

// repositoryNamePattern は、repository の宣言の name の形（`<env>/<論理名>`。usecases/image-registry の repository の名前の、
// `<project>-` の後ろ）。
var repositoryNamePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*/[a-z0-9]+(-[a-z0-9]+)*$`)

// flatNamePattern は、`/` を持てない名前の種類の、宣言の name の形。
var flatNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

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
// `<複製の project>-` の後ろ（字面。Kind.Token の種類だけが、AccountRegionToken を1つ持てる）、region は字面。names が空か、名前で見分けない種類なら
// nil を返す。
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

// IDPattern は、ID で見分ける種類（ByTaggedID・ByMembership）の、ID の形（頭の字面に、16進の小文字を 8 桁から 17 桁
// 続けたもの）を返します。ほかの種類は nil。
func (k Kind) IDPattern() *regexp.Regexp {
	if k.idLead == "" {
		return nil
	}

	return regexp.MustCompile(`^` + regexp.QuoteMeta(k.idLead) + `[0-9a-f]{8,17}$`)
}

// Lead は、名前で見分ける種類の、project に当たる語で始まる名前の頭（alias は `alias/<project>`、ほかは `<project>`）を
// 返します。project には、複製の接頭辞か、1つの run の project を渡す。
func (k Kind) Lead(project string) string {
	return k.lead + project
}
