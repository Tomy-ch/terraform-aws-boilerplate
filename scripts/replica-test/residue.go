package main

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// errUnproven は、空の一覧を受ける種類の列挙が空で、同じ run の正の対照が通っていないことを表します。
var errUnproven = xerrors.New("❌ 正の対照が通っていないので、空の列挙の種類の残存を判定できません")

// inventory は、宣言の接頭辞と tag で見つけた資源。宣言に無い種類は列挙せず、その欄は nil のままになる。
type inventory struct {
	buckets []string
	aliases []string
	targets map[string]string // aliases の名前ごとの参照先の鍵の ID（aliases と同じ応答から読む）
	roles   []string
	keys    []replicaKey

	logGroups            []string
	deliverySources      []string
	deliveryDestinations []string
	alarms               []string
	trails               []string
}

// named は、名前で見分ける種類 kind の、宣言の接頭辞で始まる名前の欄を返します。名前で見分ける種類でなければ nil。
func (inv *inventory) named(kind string) *[]string {
	switch kind {
	case "s3-bucket":
		return &inv.buckets
	case "kms-alias":
		return &inv.aliases
	case "iam-role":
		return &inv.roles
	case "log-group":
		return &inv.logGroups
	case "log-delivery-source":
		return &inv.deliverySources
	case "log-delivery-destination":
		return &inv.deliveryDestinations
	case "metric-alarm":
		return &inv.alarms
	case "cloudtrail-trail":
		return &inv.trails
	}

	return nil
}

// names は、名前で見分ける種類 kind の、宣言の接頭辞で始まる名前を返します。
func (inv inventory) names(kind string) []string {
	if p := inv.named(kind); p != nil {
		return *p
	}

	return nil
}

type replicaKey struct {
	id       string
	run      string
	state    string
	multi    bool
	deletion time.Time
}

// enumerate は、宣言した種類について、宣言の接頭辞で始まる名前（名前で見分ける種類）と、readKeys が選ぶ鍵を列挙します。aws の失敗と
// 読めない応答は error で返し、0件と読まない。Bucket・alias・role・鍵の絞る前の一覧は空にならない —— Bucket と role は sandbox の
// 常駐のものが在り、alias は KMS が region ごとに用意する alias/aws/ の alias を鍵が無くても返し、鍵は residue の時点でもこの run の
// 鍵が削除待ちで残る。そのため空なら列挙が壊れているとして replica.ErrResponse にする（「残っていない」を空の列挙で通さない）。
// replica.Kind.EmptyOK の種類は、空の一覧を受ける。
func enumerate(aws replica.AWSFunc, d declaration, region string) (inventory, error) {
	var inv inventory

	for _, k := range namedKinds(d) {
		names, err := listers[k.Name](aws, d, k, region, &inv)
		if err != nil {
			return inventory{}, err
		}

		*inv.named(k.Name) = names
	}

	if _, ok := d.Kinds[keyKind]; ok {
		var err error
		if inv.keys, err = readKeys(aws, d, region); err != nil {
			return inventory{}, err
		}
	}

	return inv, nil
}

var listers = map[string]func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, inv *inventory) ([]string, error){
	"s3-bucket": func(aws replica.AWSFunc, d declaration, k replica.Kind, _ string, _ *inventory) ([]string, error) {
		return listNames(aws, "Buckets", "Name", k.Lead(d.NamePrefix), false, "s3api", "list-buckets", "--output", "json")
	},
	"kms-alias": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, inv *inventory) ([]string, error) {
		names, targets, err := listAliases(aws, k.Lead(d.NamePrefix), region)
		inv.targets = targets

		return names, err
	},
	"iam-role": func(aws replica.AWSFunc, d declaration, k replica.Kind, _ string, _ *inventory) ([]string, error) {
		return listNames(aws, "Roles", "RoleName", k.Lead(d.NamePrefix), false, "iam", "list-roles", "--output", "json")
	},
	"log-group": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "logGroups", "logGroupName", k.Lead(d.NamePrefix), true,
			"logs", "describe-log-groups", "--log-group-name-prefix", k.Lead(d.NamePrefix), "--region", region, "--output", "json")
	},
	"log-delivery-source": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "deliverySources", "name", k.Lead(d.NamePrefix), true, "logs", "describe-delivery-sources", "--region", region, "--output", "json")
	},
	"log-delivery-destination": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "deliveryDestinations", "name", k.Lead(d.NamePrefix), true, "logs", "describe-delivery-destinations", "--region", region, "--output", "json")
	},
	"metric-alarm": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "MetricAlarms", "AlarmName", k.Lead(d.NamePrefix), true,
			"cloudwatch", "describe-alarms", "--alarm-types", "MetricAlarm", "--alarm-name-prefix", k.Lead(d.NamePrefix), "--region", region, "--output", "json")
	},
	"cloudtrail-trail": func(aws replica.AWSFunc, d declaration, k replica.Kind, region string, _ *inventory) ([]string, error) {
		return listNames(aws, "trailList", "Name", k.Lead(d.NamePrefix), true, "cloudtrail", "describe-trails", "--no-include-shadow-trails", "--region", region, "--output", "json")
	},
}

// listNames は、aws の応答の list の欄の各要素から name の欄を取り、prefix で始まるものだけを返します。list の欄が
// 無い応答と、name の欄が文字列でないか空の要素と、続きの頁が在る応答（truncated）は replica.ErrResponse にする。list の欄が
// 空の応答は、emptyOK でなければ replica.ErrResponse にする。
func listNames(aws replica.AWSFunc, list, name, prefix string, emptyOK bool, args ...string) ([]string, error) {
	raw, err := aws(args...)
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1])
	}

	if truncated(body, emptyOK) {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": 続きの頁が在るか、頁の欄を読めない")
	}

	var items []map[string]any
	if err := json.Unmarshal(body[list], &items); err != nil || items == nil {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+list+" がありません")
	}

	if len(items) == 0 && !emptyOK {
		return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+list+" が1件も無い")
	}

	var names []string

	for _, item := range items {
		n, ok := item[name].(string)
		if !ok || strings.TrimSpace(n) == "" {
			return nil, xerrors.Wrap(replica.ErrResponse, args[0]+" "+args[1]+": "+name+" がありません")
		}

		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}

	return names, nil
}

// truncated は、aws の一覧の応答が続きの頁を示すか（IsTruncated・Truncated が true か、Marker・NextMarker・
// ContinuationToken・NextToken・nextToken が空でないか、型が違う）を返します。strict なら、欄が在って null のものも、読めない応答として true にする（空の一覧を受ける種類の列挙。空の一覧を、頁の欄を読めないまま「残っていない」へ進めない）。aws CLI v2 は既定で頁を繋ぐので、続きが残る応答は想定の外であり、
// 残りの頁の資源を見ないまま照合を通さない。
func truncated(body map[string]json.RawMessage, strict bool) bool {
	for _, k := range []string{"IsTruncated", "Truncated"} {
		var b *bool
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &b) != nil || (b == nil && strict) || (b != nil && *b)) {
			return true
		}
	}

	for _, k := range []string{"Marker", "NextMarker", "ContinuationToken", "NextToken", "nextToken"} {
		var s *string
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &s) != nil || (s == nil && strict) || (s != nil && *s != "")) {
			return true
		}
	}

	return false
}

// readKeys は、region の顧客管理の鍵のうち、宣言の usecase の tag を持つものを返します。run の tag が複製の project の
// 形に当たらない鍵は run を空にして返し、checkResidue が余剰に数える。AWS 管理の鍵は tag を読まない。
func readKeys(aws replica.AWSFunc, d declaration, region string) ([]replicaKey, error) {
	raw, err := aws("kms", "list-keys", "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var listed struct {
		Keys *[]struct {
			KeyID string `json:"KeyId"`
		} `json:"Keys"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil || listed.Keys == nil || len(*listed.Keys) == 0 {
		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-keys")
	}

	var page map[string]json.RawMessage
	if err := json.Unmarshal(raw, &page); err != nil || truncated(page, false) {
		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-keys: 続きの頁が在るか、頁の欄を読めない")
	}

	pattern := d.RunPattern()

	var keys []replicaKey

	for _, k := range *listed.Keys {
		meta, err := replica.DescribeKey(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if meta.Manager != "CUSTOMER" {
			continue
		}

		tags, err := replica.KeyTags(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if tags[replica.UsecaseTagKey] != d.Usecase {
			continue
		}

		run := tags[replica.RunTagKey]
		if !pattern.MatchString(run) {
			run = ""
		}

		keys = append(keys, replicaKey{id: meta.ID, run: run, state: meta.State, multi: meta.Multi, deletion: meta.Deletion})
	}

	return keys, nil
}

// checkPresent は、apply の後に、この run の資源が宣言の数だけ見えることを確かめます（正の対照）。鍵は Enabled の
// ものだけを数える。
func checkPresent(r *replica.Report, d declaration, inv inventory, run string) {
	got := map[string]int{}

	for _, k := range namedKinds(d) {
		got[k.Name] = countPrefix(inv.names(k.Name), k.Lead(run)+"-")
	}

	for _, k := range inv.keys {
		if k.run == run && k.state == "Enabled" {
			got[keyKind]++
		}
	}

	for _, t := range d.DeclaredKinds() {
		want := d.Count(t)

		fields := []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: t}, {Name: "count", Value: strconv.Itoa(got[t])}}

		if got[t] == want {
			r.OK("この run の資源が宣言の数だけ見える", fields...)
		} else {
			r.Fail("この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）", fields...)
		}
	}
}

// checkResidue は、destroy の後に、宣言した名前で見分ける種類の資源が残っていないこと、この run の鍵（checkOwnKey）、
// 過去の run の鍵が run ごとに削除待ちの宣言の本数以下で、予定日を過ぎていないことを確かめます。過去の run の記録は
// 読めない（作業ディレクトリは run ごとに作り直す）ので、run ごとの上限は記録の本数ではなく宣言の本数にする。
// keyIDs は記録した鍵で、記録が無ければ空。proven は、この run の正の対照が通ったか（presentPassed）。通っていなければ、
// replica.Kind.EmptyOK の種類の空は数えず、その種類の公開の語を返す（呼び出し元が、判定できないとして終える）。
func checkResidue(r *replica.Report, d declaration, inv inventory, run string, keyIDs []string, now time.Time, proven bool) []string {
	remaining := 0

	var unproven, labels []string

	for _, k := range namedKinds(d) {
		n := len(inv.names(k.Name))

		switch {
		case n > 0:
			r.Fail("余剰: 複製の接頭辞の資源が destroy の後に残っている", residueFields(k.Name, "", n)...)

			remaining += n
		case k.EmptyOK && !proven:
			r.Line("⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない", residueFields(k.Name, "", 0))

			unproven = append(unproven, k.Name)
		default:
			labels = append(labels, kindLabels[k.Name])
		}
	}

	if remaining == 0 && len(labels) > 0 {
		r.OK("複製の接頭辞の " + strings.Join(labels, "・") + " は残っていない")
	}

	if _, ok := d.Kinds[keyKind]; !ok {
		return unproven
	}

	var own []replicaKey

	pending := map[string]int{}
	surplus := map[string]int{}
	expired := 0

	unparsed := map[string]int{}

	for _, k := range inv.keys {
		switch {
		case k.run == "":
			unparsed[k.state]++
		case k.run == run:
			own = append(own, k)
		case k.state != keyResidue(d).State:
			surplus[k.state]++
		default:
			pending[k.run]++
			if pending[k.run] > d.Count(keyKind) {
				surplus[k.state]++
			}

			if !k.deletion.After(now) {
				expired++
			}
		}
	}

	checkOwnKey(r, d, own, keyIDs, now)

	for _, state := range slices.Sorted(maps.Keys(surplus)) {
		r.Fail("余剰: 過去の run の鍵が、削除待ちの宣言の本数を超えるか、削除待ちでない", residueFields("kms-key", state, surplus[state])...)
	}

	for _, state := range slices.Sorted(maps.Keys(unparsed)) {
		r.Fail("余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない鍵", residueFields("kms-key", state, unparsed[state])...)
	}

	if expired > 0 {
		r.Fail("過去の run の鍵が、削除の予定日を過ぎて残っている", residueFields("kms-key", keyResidue(d).State, expired)...)
	}

	if len(surplus) == 0 && expired == 0 && len(unparsed) == 0 {
		r.OK("過去の run の鍵は、run ごとに削除待ちの宣言の本数以下で、予定日の前", residueFields("kms-key", keyResidue(d).State, sumValues(pending))...)
	}

	return unproven
}

// checkOwnKey は、この run の鍵が keyIDs の鍵だけで、どれも宣言の状態にあり、削除の予定日が now から宣言の日数の後の
// 窓の内側にあることを確かめます。keyIDs が空（記録が無い）なら、run の tag の鍵が宣言の本数以下であることを受け、
// 見えた鍵をそれぞれ確かめる（apply が鍵の一部を作る前に止まりうる）。
func checkOwnKey(r *replica.Report, d declaration, own []replicaKey, keyIDs []string, now time.Time) {
	if len(keyIDs) == 0 {
		switch {
		case len(own) == 0:
			r.OK("記録が無く、この run の鍵も見えない（apply が鍵を作る前に止まった）", residueFields("kms-key", "", 0)...)

			return
		case len(own) > d.Count(keyKind):
			r.Fail("余剰: 記録が無く、この run の鍵が宣言の本数を超えて残っている", residueFields("kms-key", "", len(own))...)

			return
		}

		for _, k := range own {
			keyIDs = append(keyIDs, k.id)
		}
	}

	others := map[string]int{}

	for _, k := range own {
		if !slices.Contains(keyIDs, k.id) {
			others[k.state]++
		}
	}

	for _, state := range slices.Sorted(maps.Keys(others)) {
		r.Fail("余剰: この run の鍵が、記録した鍵のほかにも残っている", residueFields("kms-key", state, others[state])...)
	}

	failed := false

	for _, id := range keyIDs {
		i := slices.IndexFunc(own, func(k replicaKey) bool { return k.id == id })

		switch {
		case i < 0:
			// destroy は鍵を消さずに削除待ちにするので、記録した鍵が見えないのは、列挙が壊れているか、記録が違う。
			r.Fail("この run の記録した鍵が見えない（期待残存の欠け）", residueFields("kms-key", "", 0)...)
		case own[i].state != keyResidue(d).State:
			r.Fail("余剰: この run の鍵が削除待ちになっていない", residueFields("kms-key", own[i].state, 1)...)
		case !inWindow(d, own[i].deletion, now):
			r.Fail("この run の鍵の削除の予定日が、宣言の日数の窓の外", residueFields("kms-key", own[i].state, 1)...)
		default:
			continue
		}

		failed = true
	}

	if !failed {
		r.OK("この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側", residueFields("kms-key", keyResidue(d).State, len(keyIDs))...)
	}
}

// inWindow は、削除の予定日 deletion が、now から宣言の日数の後の、宣言の時間の窓の内側（端を含む）かを返します。
func inWindow(d declaration, deletion, now time.Time) bool {
	due := now.Add(time.Duration(keyResidue(d).DeletionAfterDays) * 24 * time.Hour)
	tolerance := time.Duration(keyResidue(d).ToleranceHours) * time.Hour

	return !deletion.Before(due.Add(-tolerance)) && !deletion.After(due.Add(tolerance))
}

// kindLabels は、名前で見分ける種類の、固定の文に書く呼び名。
var kindLabels = map[string]string{
	"s3-bucket": "Bucket", "kms-alias": "alias", "iam-role": "role", "log-group": "Log Group", "log-delivery-source": "配送元",
	"log-delivery-destination": "配送先", "metric-alarm": "alarm", "cloudtrail-trail": "trail",
}

// namedLabels は、宣言した名前で見分ける種類の、固定の文に書く呼び名を、列挙する順で返します。
func namedLabels(d declaration) []string {
	named := namedKinds(d)
	out := make([]string, 0, len(named))

	for _, k := range named {
		out = append(out, kindLabels[k.Name])
	}

	return out
}

func residueFields(resource, state string, n int) []publicdiag.Field {
	return []publicdiag.Field{
		{Name: "kind", Value: "residue"}, {Name: "resource", Value: resource}, {Name: "state", Value: state}, {Name: "count", Value: strconv.Itoa(n)},
	}
}

func sumValues(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}

	return n
}

func countPrefix(names []string, prefix string) int {
	n := 0

	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}

	return n
}

// checkRecorded は、apply の記録した名前と鍵が、この run の資源として見えることを
// 確かめます（数だけでなく、記録と列挙の2つの経路の名前を突き合わせる。ADR-0702 決定15）。鍵は Enabled のものだけを
// 数える。
func checkRecorded(r *replica.Report, d declaration, rec replica.Record, inv inventory, run string) {
	missing := map[string]int{}

	for _, k := range namedKinds(d) {
		missing[k.Name] = countMissing(rec.Resources[k.Name], inv.names(k.Name))
	}

	for _, id := range rec.KeyIDs() {
		if !slices.ContainsFunc(inv.keys, func(k replicaKey) bool { return k.id == id && k.run == run && k.state == "Enabled" }) {
			missing[keyKind]++
		}
	}

	total := 0

	for _, t := range d.DeclaredKinds() {
		if missing[t] > 0 {
			r.Fail("記録した資源が、この run の資源として見えない", residueFields(t, "", missing[t])...)
		}

		total += missing[t]
	}

	if total == 0 {
		r.OK("記録した資源が、すべてこの run の資源として見える", publicdiag.Field{Name: "kind", Value: "residue"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(rec.Count())})
	}
}

func countMissing(want, got []string) int {
	n := 0

	for _, w := range want {
		if !slices.Contains(got, w) {
			n++
		}
	}

	return n
}

func (j *job) present() error {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	checkPresent(j.r, j.decl, inv, j.o.run)

	if found {
		checkRecorded(j.r, j.decl, rec, inv, j.o.run)
	} else {
		j.r.Note("apply の記録が無いので、記録した名前との突き合わせをしない")
	}

	return nil
}

// residue は、destroy の後の照合（checkResidue）を、記録の鍵 ID で行います。記録が無ければ、この run の鍵を run の
// tag で照らす。
func (j *job) residue() error {
	rec, found, err := j.optionalRecord()
	if err != nil {
		return err
	}

	if !found {
		j.r.Note("apply の記録が無いので、この run の鍵を run の tag で照らす")
	}

	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	var keyIDs []string
	if found {
		keyIDs = rec.KeyIDs()
	}

	// 記録は -run と -region に照らして読み、apply は資源を作る前に正の対照の結果を置き直すので、記録が在れば、結果はこの run のものである。
	if unproven := checkResidue(j.r, j.decl, inv, j.o.run, keyIDs, j.d.now(), found && j.presentPassed()); len(unproven) > 0 {
		return errUnproven
	}

	return nil
}

// declaresEmptyOK は、宣言が、空の一覧を受ける種類（replica.Kind.EmptyOK）を1つでも持つかを返します。
func declaresEmptyOK(d declaration) bool {
	return slices.ContainsFunc(namedKinds(d), func(k replica.Kind) bool { return k.EmptyOK })
}

// presentPassed は、空の一覧を受ける種類（replica.Kind.EmptyOK）を宣言する usecase について、この run の正の対照（present）の
// 結果が 0 かを返します。結果が無いか、読めないか、0 でなければ false。そういう種類を宣言しない usecase は、結果を読まずに true。
func (j *job) presentPassed() bool {
	if !declaresEmptyOK(j.decl) {
		return true
	}

	raw, err := j.d.readFile(filepath.Join(j.o.work, replica.ResultsDir, replica.StepPresent))

	return err == nil && strings.TrimSpace(string(raw)) == "0"
}
