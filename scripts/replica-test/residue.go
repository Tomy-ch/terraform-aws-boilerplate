package main

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awstime"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var errResponse = xerrors.New("❌ aws の応答を読めません")

type inventory struct {
	buckets []string
	aliases []string
	targets map[string]string // aliases の名前ごとの参照先の鍵の ID（aliases と同じ応答から読む）
	roles   []string
	keys    []replicaKey
}

type replicaKey struct {
	id       string
	run      string
	state    string
	multi    bool
	deletion time.Time
}

// enumerate は、宣言の接頭辞で始まる Bucket・alias・role と、readKeys が選ぶ鍵を列挙します。aws の失敗と読めない
// 応答は error で返し、0件と読まない。絞る前の一覧は空にならない —— Bucket と role は sandbox の常駐のものが在り、
// alias は KMS が region ごとに用意する alias/aws/ の alias を鍵が無くても返し、鍵は residue の時点でもこの run の鍵が
// 削除待ちで残る。そのため空なら列挙が壊れているとして errResponse にする（「残っていない」を空の列挙で通さない）。
func enumerate(aws awsFunc, d declaration, region string) (inventory, error) {
	var inv inventory

	var err error

	if inv.buckets, err = listNames(aws, "Buckets", "Name", d.NamePrefix, "s3api", "list-buckets", "--output", "json"); err != nil {
		return inventory{}, err
	}

	if inv.aliases, inv.targets, err = listAliases(aws, d, region); err != nil {
		return inventory{}, err
	}

	if inv.roles, err = listNames(aws, "Roles", "RoleName", d.NamePrefix, "iam", "list-roles", "--output", "json"); err != nil {
		return inventory{}, err
	}

	if inv.keys, err = readKeys(aws, d, region); err != nil {
		return inventory{}, err
	}

	return inv, nil
}

// listNames は、aws の応答の list の欄の各要素から name の欄を取り、prefix で始まるものだけを返します。list の欄が
// 無いか空の応答と、name の欄が文字列でないか空の要素と、続きの頁が在る応答（truncated）は errResponse にする。
func listNames(aws awsFunc, list, name, prefix string, args ...string) ([]string, error) {
	raw, err := aws(args...)
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1])
	}

	if truncated(body) {
		return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1]+": 続きの頁が在る")
	}

	var items []map[string]any
	if err := json.Unmarshal(body[list], &items); err != nil || items == nil {
		return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1]+": "+list+" がありません")
	}

	if len(items) == 0 {
		return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1]+": "+list+" が1件も無い")
	}

	var names []string

	for _, item := range items {
		n, ok := item[name].(string)
		if !ok || strings.TrimSpace(n) == "" {
			return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1]+": "+name+" がありません")
		}

		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}

	return names, nil
}

// truncated は、aws の一覧の応答が続きの頁を示すか（IsTruncated・Truncated が true か、Marker・NextMarker・
// ContinuationToken・NextToken が空でない）を返します。aws CLI v2 は既定で頁を繋ぐので、続きが残る応答は想定の外であり、
// 残りの頁の資源を見ないまま照合を通さない。
func truncated(body map[string]json.RawMessage) bool {
	for _, k := range []string{"IsTruncated", "Truncated"} {
		var b bool
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &b) != nil || b) {
			return true
		}
	}

	for _, k := range []string{"Marker", "NextMarker", "ContinuationToken", "NextToken"} {
		var s string
		if raw, ok := body[k]; ok && (json.Unmarshal(raw, &s) != nil || s != "") {
			return true
		}
	}

	return false
}

// readKeys は、region の顧客管理の鍵のうち、宣言の usecase の tag を持つものを返します。run の tag が複製の project の
// 形に当たらない鍵は run を空にして返し、checkResidue が余剰に数える。AWS 管理の鍵は tag を読まない。
func readKeys(aws awsFunc, d declaration, region string) ([]replicaKey, error) {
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
		return nil, xerrors.Wrap(errResponse, "kms list-keys")
	}

	var page map[string]json.RawMessage
	if err := json.Unmarshal(raw, &page); err != nil || truncated(page) {
		return nil, xerrors.Wrap(errResponse, "kms list-keys: 続きの頁が在る")
	}

	pattern := d.runPattern()

	var keys []replicaKey

	for _, k := range *listed.Keys {
		meta, err := describeKey(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if meta.manager != "CUSTOMER" {
			continue
		}

		tags, err := keyTags(aws, region, k.KeyID)
		if err != nil {
			return nil, err
		}

		if tags[d.UsecaseTag] != d.Usecase {
			continue
		}

		run := tags[d.RunTag]
		if !pattern.MatchString(run) {
			run = ""
		}

		keys = append(keys, replicaKey{id: meta.id, run: run, state: meta.state, multi: meta.multi, deletion: meta.deletion})
	}

	return keys, nil
}

type keyMetadata struct {
	id       string
	manager  string
	state    string
	multi    bool
	deletion time.Time
}

// describeKey は、鍵の ID・管理者・状態・multi-Region・削除の予定日を読みます（予定日の形は awstime.Parse）。管理者が
// AWS か CUSTOMER のどちらでもない応答は errResponse にする —— 読めない管理者の鍵を tag を見ずに照合から落とさない。
func describeKey(aws awsFunc, region, id string) (keyMetadata, error) {
	raw, err := aws("kms", "describe-key", "--region", region, "--key-id", id, "--output", "json")
	if err != nil {
		return keyMetadata{}, err
	}

	var body struct {
		KeyMetadata *struct {
			KeyID        string          `json:"KeyId"`
			KeyManager   string          `json:"KeyManager"`
			KeyState     string          `json:"KeyState"`
			MultiRegion  *bool           `json:"MultiRegion"`
			DeletionDate json.RawMessage `json:"DeletionDate"`
		} `json:"KeyMetadata"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.KeyMetadata == nil || body.KeyMetadata.KeyID == "" ||
		(body.KeyMetadata.KeyManager != "AWS" && body.KeyMetadata.KeyManager != "CUSTOMER") || body.KeyMetadata.KeyState == "" || body.KeyMetadata.KeyID != id || body.KeyMetadata.MultiRegion == nil {
		return keyMetadata{}, xerrors.Wrap(errResponse, "kms describe-key")
	}

	m := body.KeyMetadata

	deletion, err := awstime.Parse(m.DeletionDate)
	if err != nil {
		return keyMetadata{}, xerrors.Wrap(errResponse, "kms describe-key: DeletionDate")
	}

	return keyMetadata{id: m.KeyID, manager: m.KeyManager, state: m.KeyState, multi: *m.MultiRegion, deletion: deletion}, nil
}

// keyTags は、鍵の tag を読みます。Tags の欄が無いか null の応答、key か値の欠けた要素、同じ key の重なり、続きの頁
// （Truncated か NextMarker）は errResponse に、aws の失敗はそのまま返す —— 欠けた値を空文字として読まない。
func keyTags(aws awsFunc, region, id string) (map[string]string, error) {
	raw, err := aws("kms", "list-resource-tags", "--region", region, "--key-id", id, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body struct {
		Tags *[]struct {
			TagKey   *string `json:"TagKey"`
			TagValue *string `json:"TagValue"`
		} `json:"Tags"`
		Truncated  bool   `json:"Truncated"`
		NextMarker string `json:"NextMarker"`
	}

	switch {
	case json.Unmarshal(raw, &body) != nil || body.Tags == nil:
		return nil, xerrors.Wrap(errResponse, "kms list-resource-tags")
	case body.Truncated || body.NextMarker != "":
		return nil, xerrors.Wrap(errResponse, "kms list-resource-tags: 続きの頁が在る")
	}

	tags := map[string]string{}

	for _, t := range *body.Tags {
		if t.TagKey == nil || t.TagValue == nil {
			return nil, xerrors.Wrap(errResponse, "kms list-resource-tags: key か値の欠けた tag")
		}

		if _, dup := tags[*t.TagKey]; dup {
			return nil, xerrors.Wrap(errResponse, "kms list-resource-tags: 同じ key の tag が2つ")
		}

		tags[*t.TagKey] = *t.TagValue
	}

	return tags, nil
}

// checkPresent は、apply の後に、この run の資源が宣言の数だけ見えることを確かめます（正の対照）。鍵は Enabled の
// ものだけを数える。
func checkPresent(r *report, d declaration, inv inventory, run string) {
	got := map[string]int{
		"s3-bucket": countPrefix(inv.buckets, run+"-"),
		"kms-alias": countPrefix(inv.aliases, "alias/"+run+"-"),
		"iam-role":  countPrefix(inv.roles, run+"-"),
	}

	for _, k := range inv.keys {
		if k.run == run && k.state == "Enabled" {
			got["kms-key"]++
		}
	}

	for _, t := range resourceTypes {
		want, ok := d.Present[t]
		if !ok {
			continue
		}

		fields := []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: t}, {Name: "count", Value: strconv.Itoa(got[t])}}

		if got[t] == want {
			r.ok("この run の資源が宣言の数だけ見える", fields...)
		} else {
			r.fail("この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）", fields...)
		}
	}
}

// checkResidue は、destroy の後に、宣言の接頭辞の Bucket・alias・role が残っていないこと、この run の鍵（checkOwnKey）、
// 過去の run の鍵が run ごとに削除待ちの宣言の本数以下で、予定日を過ぎていないことを確かめます。過去の run の記録は
// 読めない（作業ディレクトリは run ごとに作り直す）ので、run ごとの上限は記録の本数ではなく宣言の本数にする。
// keyIDs は記録した鍵で、記録が無ければ空。
func checkResidue(r *report, d declaration, inv inventory, run string, keyIDs []string, now time.Time) {
	named := map[string][]string{"s3-bucket": inv.buckets, "kms-alias": inv.aliases, "iam-role": inv.roles}
	for _, t := range resourceTypes {
		if len(named[t]) > 0 {
			r.fail("余剰: 複製の接頭辞の資源が destroy の後に残っている", residueFields(t, "", len(named[t]))...)
		}
	}

	if len(inv.buckets)+len(inv.aliases)+len(inv.roles) == 0 {
		r.ok("複製の接頭辞の Bucket・alias・role は残っていない")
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
		case k.state != d.ResidueKey.State:
			surplus[k.state]++
		default:
			pending[k.run]++
			if pending[k.run] > d.Present["kms-key"] {
				surplus[k.state]++
			}

			if !k.deletion.After(now) {
				expired++
			}
		}
	}

	checkOwnKey(r, d, own, keyIDs, now)

	for _, state := range slices.Sorted(maps.Keys(surplus)) {
		r.fail("余剰: 過去の run の鍵が、削除待ちの宣言の本数を超えるか、削除待ちでない", residueFields("kms-key", state, surplus[state])...)
	}

	for _, state := range slices.Sorted(maps.Keys(unparsed)) {
		r.fail("余剰: usecase の tag を持つが、run の tag が複製の project の形に当たらない鍵", residueFields("kms-key", state, unparsed[state])...)
	}

	if expired > 0 {
		r.fail("過去の run の鍵が、削除の予定日を過ぎて残っている", residueFields("kms-key", d.ResidueKey.State, expired)...)
	}

	if len(surplus) == 0 && expired == 0 && len(unparsed) == 0 {
		r.ok("過去の run の鍵は、run ごとに削除待ちの宣言の本数以下で、予定日の前", residueFields("kms-key", d.ResidueKey.State, sumValues(pending))...)
	}
}

// checkOwnKey は、この run の鍵が keyIDs の鍵だけで、どれも宣言の状態にあり、削除の予定日が now から宣言の日数の後の
// 窓の内側にあることを確かめます。keyIDs が空（記録が無い）なら、run の tag の鍵が宣言の本数以下であることを受け、
// 見えた鍵をそれぞれ確かめる（apply が鍵の一部を作る前に止まりうる）。
func checkOwnKey(r *report, d declaration, own []replicaKey, keyIDs []string, now time.Time) {
	if len(keyIDs) == 0 {
		switch {
		case len(own) == 0:
			r.ok("記録が無く、この run の鍵も見えない（apply が鍵を作る前に止まった）", residueFields("kms-key", "", 0)...)

			return
		case len(own) > d.Present["kms-key"]:
			r.fail("余剰: 記録が無く、この run の鍵が宣言の本数を超えて残っている", residueFields("kms-key", "", len(own))...)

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
		r.fail("余剰: この run の鍵が、記録した鍵のほかにも残っている", residueFields("kms-key", state, others[state])...)
	}

	failed := false

	for _, id := range keyIDs {
		i := slices.IndexFunc(own, func(k replicaKey) bool { return k.id == id })

		switch {
		case i < 0:
			// destroy は鍵を消さずに削除待ちにするので、記録した鍵が見えないのは、列挙が壊れているか、記録が違う。
			r.fail("この run の記録した鍵が見えない（期待残存の欠け）", residueFields("kms-key", "", 0)...)
		case own[i].state != d.ResidueKey.State:
			r.fail("余剰: この run の鍵が削除待ちになっていない", residueFields("kms-key", own[i].state, 1)...)
		case !inWindow(d, own[i].deletion, now):
			r.fail("この run の鍵の削除の予定日が、宣言の日数の窓の外", residueFields("kms-key", own[i].state, 1)...)
		default:
			continue
		}

		failed = true
	}

	if !failed {
		r.ok("この run の記録した鍵は、どれも削除待ちで、予定日が宣言の日数の窓の内側", residueFields("kms-key", d.ResidueKey.State, len(keyIDs))...)
	}
}

// inWindow は、削除の予定日 deletion が、now から宣言の日数の後の、宣言の時間の窓の内側（端を含む）かを返します。
func inWindow(d declaration, deletion, now time.Time) bool {
	due := now.Add(time.Duration(d.ResidueKey.DeletionAfterDays) * 24 * time.Hour)
	tolerance := time.Duration(d.ResidueKey.ToleranceHours) * time.Hour

	return !deletion.Before(due.Add(-tolerance)) && !deletion.After(due.Add(tolerance))
}

func residueFields(resource, state string, n int) []publicdiag.Field {
	return []publicdiag.Field{
		{Name: "kind", Value: "residue"}, {Name: "resource", Value: resource}, {Name: "state", Value: state}, {Name: "count", Value: strconv.Itoa(n)},
	}
}

// sumValues は、run ごとの鍵の本数の和（過去の run の削除待ちの鍵の本数）。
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

// checkRecorded は、apply の記録した名前（3つの Bucket・2つの alias・空の role）と2本の鍵が、この run の資源として見えることを
// 確かめます（数だけでなく、記録と列挙の2つの経路の名前を突き合わせる。ADR-0702 決定15）。鍵は Enabled のものだけを
// 数える。
func checkRecorded(r *report, rec record, inv inventory, run string) {
	missing := map[string]int{
		"s3-bucket": countMissing(rec.buckets(), inv.buckets),
		"kms-alias": countMissing(rec.aliases(), inv.aliases),
		"iam-role":  countMissing(rec.EmptyRoleNames, inv.roles),
	}

	for _, id := range rec.keyIDs() {
		if !slices.ContainsFunc(inv.keys, func(k replicaKey) bool { return k.id == id && k.run == run && k.state == "Enabled" }) {
			missing["kms-key"]++
		}
	}

	total := 0

	for _, t := range resourceTypes {
		if missing[t] > 0 {
			r.fail("記録した資源が、この run の資源として見えない", residueFields(t, "", missing[t])...)
		}

		total += missing[t]
	}

	if total == 0 {
		r.ok("記録した資源が、すべてこの run の資源として見える", publicdiag.Field{Name: "kind", Value: "residue"},
			publicdiag.Field{Name: "count", Value: strconv.Itoa(len(rec.buckets()) + len(rec.aliases()) + len(rec.EmptyRoleNames) + len(rec.keyIDs()))})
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
		checkRecorded(j.r, rec, inv, j.o.run)
	} else {
		j.r.note("apply の記録が無いので、記録した名前との突き合わせをしない")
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
		j.r.note("apply の記録が無いので、この run の鍵を run の tag で照らす")
	}

	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	var keyIDs []string
	if found {
		keyIDs = rec.keyIDs()
	}

	checkResidue(j.r, j.decl, inv, j.o.run, keyIDs, j.d.now())

	return nil
}
