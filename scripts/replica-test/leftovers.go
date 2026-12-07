package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// replicaEnv は、複製を置く検証の器の env（ADR-0401 決定14）。
const replicaEnv = "sandbox"

// replicaRoles は、fixture（usecases/state-backend/tests/integration/replica/main.tf の local.empty_roles）が作る role の
// 名前の `<複製の project>-sandbox-ci-` の後ろ。ここに無い後ろの role は、複製の形でも消す対象にしない。fixture の role を
// 変えるときは、ここも変える。
var replicaRoles = []string{"plan", "apply-identity", "unlock-identity", "unlock"}

// forms は、複製の資源の名前の形。所有の根拠の1つで、形に当たらない接頭辞の資源は消す対象にしない。
type forms struct {
	bucket *regexp.Regexp
	role   *regexp.Regexp
	alias  *regexp.Regexp
}

func newForms(d declaration, region string) forms {
	project := fmt.Sprintf(`%s[0-9a-z]{2,%d}`, regexp.QuoteMeta(d.NamePrefix), maxProject-len(d.NamePrefix))
	env := regexp.QuoteMeta(replicaEnv)

	roles := make([]string, 0, len(replicaRoles))
	for _, r := range replicaRoles {
		roles = append(roles, regexp.QuoteMeta(r))
	}

	return forms{
		bucket: regexp.MustCompile(`^` + project + `-` + env + `-(?:tfstate|tfplan|tfapply)-[0-9]{12}-` + regexp.QuoteMeta(region) + `-an$`),
		role:   regexp.MustCompile(`^` + project + `-` + env + `-ci-(?:` + strings.Join(roles, "|") + `)$`),
		alias:  regexp.MustCompile(`^alias/` + project + `-` + env + `-(?:tfstate|tfoutput)$`),
	}
}

// listAliases は、region の alias を1回の kms list-aliases で読み、宣言の接頭辞で始まる alias の名前と、その参照先の鍵の
// ID を同じ応答から返します（参照先を持たない alias は空文字）。名前と参照先を別の要求で読むと、2つの応答の間で alias が
// 変わりうる。Aliases の欄が無いか null か0件の応答（KMS は region ごとに alias/aws/ の alias を返す）、名前の欠けたか
// 空の要素、続きの頁（Truncated か NextMarker）は errResponse に、aws の失敗はそのまま返す。
func listAliases(aws awsFunc, d declaration, region string) ([]string, map[string]string, error) {
	raw, err := aws("kms", "list-aliases", "--region", region, "--output", "json")
	if err != nil {
		return nil, nil, err
	}

	var body struct {
		Aliases *[]struct {
			AliasName   *string `json:"AliasName"`
			TargetKeyID string  `json:"TargetKeyId"`
		} `json:"Aliases"`
		Truncated  bool   `json:"Truncated"`
		NextMarker string `json:"NextMarker"`
	}

	switch {
	case json.Unmarshal(raw, &body) != nil || body.Aliases == nil || len(*body.Aliases) == 0:
		return nil, nil, xerrors.Wrap(errResponse, "kms list-aliases")
	case body.Truncated || body.NextMarker != "":
		return nil, nil, xerrors.Wrap(errResponse, "kms list-aliases: 続きの頁が在る")
	}

	var names []string

	targets := map[string]string{}

	for _, a := range *body.Aliases {
		if a.AliasName == nil || strings.TrimSpace(*a.AliasName) == "" {
			return nil, nil, xerrors.Wrap(errResponse, "kms list-aliases: AliasName がありません")
		}

		if strings.HasPrefix(*a.AliasName, "alias/"+d.NamePrefix) {
			names = append(names, *a.AliasName)
			targets[*a.AliasName] = a.TargetKeyID
		}
	}

	return names, targets, nil
}

// 消さない余剰の理由。人に返す非公開の報告（leftovers-report）にだけ書く。
const (
	heldNameForm  = "name-form"    // 名前が複製の形に当たらない
	heldRunTag    = "run-tag"      // usecase の tag を持つが、run の tag が複製の形に当たらない鍵
	heldMulti     = "multi-region" // multi-Region の鍵（掃除の driver は予約しない）
	heldExpired   = "expired"      // 削除の予定日を過ぎて残る鍵
	heldOverCount = "over-count"   // run ごとの削除待ちの本数が宣言の kms-key の本数を超えた鍵
	heldTarget    = "target"       // 参照先が複製の鍵でない alias
)

type held struct {
	Resource string `json:"resource"`
	ID       string `json:"id"`
	State    string `json:"state,omitempty"`
	Reason   string `json:"reason"`
}

// classify は、宣言の接頭辞と tag で見つけた資源を、所有の根拠を確かめた消してよい余剰と、消さない余剰（件数と、1件ごとの
// 識別子と理由）に、now を分けた時刻として分けます（ADR-0401 決定16 の照合、ADR-0602 決定13 の掃除の role）。run を
// 問わない —— 掃除は検証の後に同じ workflow の group で直列に走るので、走っている run の複製は無い。
//
//   - Bucket と role: 名前が複製の形に当たれば消してよい。当たらない接頭辞の資源は消さない
//   - 鍵: usecase の tag を持ち run の tag が複製の形の鍵のうち、宣言の状態（削除待ち）でないものは、削除の予約をしてよい。
//     削除待ちのうち run ごとに宣言の `kms-key` の本数を超えた分と、予定日を過ぎたものと、run の tag が形に当たらないものは消さない（予約し直せない）。
//     multi-Region の鍵（MultiRegion か、ID が mrk- で始まる）は状態を問わず消さない —— 掃除の driver は予約せず、作業ファイルの鍵の ID の形にも当たらない
//   - alias: 名前が複製の形で、参照先が上の鍵のどれかのものだけを消してよい
func classify(d declaration, inv inventory, targets map[string]string, region string, now time.Time) (leftover.Set, []held) {
	f := newForms(d, region)
	undeletable := map[string]int{}
	set := leftover.Set{
		GeneratedAt: now.UTC(), Region: region, Buckets: []string{}, Roles: []string{}, Aliases: []leftover.Alias{}, Keys: []string{},
		Undeletable: undeletable, Tags: d.keyTags(),
	}

	var kept []held

	hold := func(resource, id, state, reason string) {
		undeletable[resource]++
		kept = append(kept, held{Resource: resource, ID: id, State: state, Reason: reason})
	}

	for _, b := range inv.buckets {
		if f.bucket.MatchString(b) {
			set.Buckets = append(set.Buckets, b)
		} else {
			hold("s3-bucket", b, "", heldNameForm)
		}
	}

	for _, r := range inv.roles {
		if f.role.MatchString(r) {
			set.Roles = append(set.Roles, r)
		} else {
			hold("iam-role", r, "", heldNameForm)
		}
	}

	replica := map[string]bool{}
	pending := map[string]int{}

	for _, k := range inv.keys {
		if k.run == "" {
			hold("kms-key", k.id, k.state, heldRunTag)

			continue
		}

		if k.multi || strings.HasPrefix(k.id, "mrk-") {
			hold("kms-key", k.id, k.state, heldMulti)

			continue
		}

		replica[k.id] = true

		switch {
		case k.state != d.ResidueKey.State:
			set.Keys = append(set.Keys, k.id)
		case !k.deletion.After(now):
			hold("kms-key", k.id, k.state, heldExpired)
		default:
			pending[k.run]++
			if pending[k.run] > d.Present["kms-key"] {
				hold("kms-key", k.id, k.state, heldOverCount)
			}
		}
	}

	for _, name := range slices.Sorted(maps.Keys(targets)) {
		switch {
		case !f.alias.MatchString(name):
			hold("kms-alias", name, "", heldNameForm)
		case !replica[targets[name]]:
			hold("kms-alias", name, "", heldTarget)
		default:
			set.Aliases = append(set.Aliases, leftover.Alias{Name: name, Target: targets[name]})
		}
	}

	slices.Sort(set.Buckets)
	slices.Sort(set.Roles)
	slices.Sort(set.Keys)

	return set, kept
}

// leftovers は、region の複製の余剰を照合で分け、消してよい識別子を作業ディレクトリの leftovers.json へ書きます。公開の面には
// 種類ごとの件数だけを出す。消さない余剰があれば NG（1）にするが、作業ファイルは書く —— 掃除は消せる分を消す。前の起動の
// 作業ファイルと結果は、run が resetLeftovers で先に消している。
func (j *job) leftovers() error {
	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	set, _ := classify(j.decl, inv, inv.targets, j.o.region, j.d.now())

	raw, err := leftover.Marshal(set)
	if err != nil {
		return err
	}

	if err := j.d.mkdirAll(j.o.work, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "作業ディレクトリを作れません")
	}

	if err := j.d.writeFile(filepath.Join(j.o.work, leftover.File), raw, 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "余剰の作業ファイルを書けません")
	}

	counts := map[string]int{"s3-bucket": len(set.Buckets), "iam-role": len(set.Roles), "kms-alias": len(set.Aliases), "kms-key": len(set.Keys)}
	for _, t := range resourceTypes {
		j.r.ok("消してよい余剰", residueFields(t, "", counts[t])...)
	}

	for _, t := range resourceTypes {
		if n := set.Undeletable[t]; n > 0 {
			j.r.fail("余剰: 所有の根拠を確かめられないか、消せない状態の資源が残っている（人が確かめる）", residueFields(t, "", n)...)
		}
	}

	return j.r.result()
}

// resetLeftovers は、前の起動の余剰の作業ファイルを消し、results/leftovers と削除の後の照合の results/postcheck を2
// （判定できない）で置き直します。leftovers が宣言を読む前に呼ぶ —— 途中で落ちた起動のあとに、掃除の driver が前の起動の
// 余剰を読まず、verdict が前の起動の削除の後の照合の結果を読まない。
func resetLeftovers(d deps, work string) error {
	if err := d.remove(filepath.Join(work, leftover.File)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(errPrecondition, "前の余剰の作業ファイルを消せません")
	}

	for _, step := range []string{leftover.Step, leftover.PostcheckStep} {
		if err := writeResult(d, work, step, 2); err != nil {
			return err
		}
	}

	return nil
}
