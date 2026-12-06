package main

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var errResponse = xerrors.New("❌ aws の応答を読めません")

// inventory は、宣言の接頭辞と tag で見つけた複製の資源。
type inventory struct {
	buckets []string
	aliases []string
	roles   []string
	keys    []replicaKey
}

type replicaKey struct {
	id       string
	run      string
	state    string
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

	if inv.aliases, err = listNames(aws, "Aliases", "AliasName", "alias/"+d.NamePrefix, "kms", "list-aliases", "--region", region, "--output", "json"); err != nil {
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
// 無いか空の応答と、name の欄が文字列でない要素は errResponse にする。
func listNames(aws awsFunc, list, name, prefix string, args ...string) ([]string, error) {
	raw, err := aws(args...)
	if err != nil {
		return nil, err
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1])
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
		if !ok {
			return nil, xerrors.Wrap(errResponse, args[0]+" "+args[1]+": "+name+" がありません")
		}

		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}

	return names, nil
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

		keys = append(keys, replicaKey{id: meta.id, run: run, state: meta.state, deletion: meta.deletion})
	}

	return keys, nil
}

type keyMetadata struct {
	id       string
	manager  string
	state    string
	deletion time.Time
}

// describeKey は、鍵の ID・管理者・状態・削除の予定日を読みます（予定日の形は parseDate）。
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
			DeletionDate json.RawMessage `json:"DeletionDate"`
		} `json:"KeyMetadata"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.KeyMetadata == nil || body.KeyMetadata.KeyID == "" ||
		body.KeyMetadata.KeyManager == "" || body.KeyMetadata.KeyState == "" || body.KeyMetadata.KeyID != id {
		return keyMetadata{}, xerrors.Wrap(errResponse, "kms describe-key")
	}

	m := body.KeyMetadata

	deletion, err := parseDate(m.DeletionDate)
	if err != nil {
		return keyMetadata{}, xerrors.Wrap(errResponse, "kms describe-key: DeletionDate")
	}

	return keyMetadata{id: m.KeyID, manager: m.KeyManager, state: m.KeyState, deletion: deletion}, nil
}

// maxEpoch は、秒の数として読む上限（9999-12-31T23:59:59Z）。超える値は int64 の秒へ移すと溢れうる。
const maxEpoch = 253402300799

// parseDate は、欠けた欄を零値の時刻に、aws CLI の既定の ISO 8601 の文字列と秒の数を時刻に読みます。
func parseDate(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return time.Time{}, nil
	}

	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return time.Time{}, errResponse
		}

		return t, nil
	}

	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || f <= 0 || f > maxEpoch {
		return time.Time{}, errResponse
	}

	sec, frac := math.Modf(f)

	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}

func keyTags(aws awsFunc, region, id string) (map[string]string, error) {
	raw, err := aws("kms", "list-resource-tags", "--region", region, "--key-id", id, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body struct {
		Tags *[]struct {
			TagKey   string `json:"TagKey"`
			TagValue string `json:"TagValue"`
		} `json:"Tags"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Tags == nil {
		return nil, xerrors.Wrap(errResponse, "kms list-resource-tags")
	}

	tags := map[string]string{}
	for _, t := range *body.Tags {
		tags[t.TagKey] = t.TagValue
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

	due := now.Add(time.Duration(d.ResidueKey.DeletionAfterDays) * 24 * time.Hour)
	tolerance := time.Duration(d.ResidueKey.ToleranceHours) * time.Hour
	failed := false

	for _, id := range keyIDs {
		i := slices.IndexFunc(own, func(k replicaKey) bool { return k.id == id })

		switch {
		case i < 0:
			// destroy は鍵を消さずに削除待ちにするので、記録した鍵が見えないのは、列挙が壊れているか、記録が違う。
			r.fail("この run の記録した鍵が見えない（期待残存の欠け）", residueFields("kms-key", "", 0)...)
		case own[i].state != d.ResidueKey.State:
			r.fail("余剰: この run の鍵が削除待ちになっていない", residueFields("kms-key", own[i].state, 1)...)
		case own[i].deletion.Before(due.Add(-tolerance)) || own[i].deletion.After(due.Add(tolerance)):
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

// present は、apply の後の正の対照（checkPresent）と、記録があれば記録との突き合わせ（checkRecorded）を行います。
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
