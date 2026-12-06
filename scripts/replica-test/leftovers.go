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

// aliasTargets は、region の alias のうち、宣言の接頭辞で始まるものの参照先の鍵の ID を返します。参照先を持たない
// alias は空文字にする。aws の失敗と読めない応答は error で返す。一覧が空の応答は enumerate と同じ理由で errResponse。
func aliasTargets(aws awsFunc, d declaration, region string) (map[string]string, error) {
	raw, err := aws("kms", "list-aliases", "--region", region, "--output", "json")
	if err != nil {
		return nil, err
	}

	var body struct {
		Aliases *[]struct {
			AliasName   *string `json:"AliasName"`
			TargetKeyID string  `json:"TargetKeyId"`
		} `json:"Aliases"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Aliases == nil || len(*body.Aliases) == 0 {
		return nil, xerrors.Wrap(errResponse, "kms list-aliases")
	}

	targets := map[string]string{}

	for _, a := range *body.Aliases {
		if a.AliasName == nil {
			return nil, xerrors.Wrap(errResponse, "kms list-aliases: AliasName がありません")
		}

		if strings.HasPrefix(*a.AliasName, "alias/"+d.NamePrefix) {
			targets[*a.AliasName] = a.TargetKeyID
		}
	}

	return targets, nil
}

// classify は、宣言の接頭辞と tag で見つけた資源を、所有の根拠を確かめた消してよい余剰と、消さない余剰（件数）に、now を
// 分けた時刻として分けます
// （ADR-0401 決定16 の照合、ADR-0602 決定13 の掃除の role）。run を問わない —— 掃除は検証の後に同じ workflow の group で
// 直列に走るので、走っている run の複製は無い。
//
//   - Bucket と role: 名前が複製の形に当たれば消してよい。当たらない接頭辞の資源は消さない
//   - 鍵: usecase の tag を持ち run の tag が複製の形の鍵のうち、宣言の状態（削除待ち）でないものは、削除の予約をしてよい。
//     削除待ちのうち run ごとに宣言の `kms-key` の本数を超えた分と、予定日を過ぎたものと、run の tag が形に当たらないものは消さない（予約し直せない）
//   - alias: 名前が複製の形で、参照先が上の鍵のどれかのものだけを消してよい
func classify(d declaration, inv inventory, targets map[string]string, region string, now time.Time) leftover.Set {
	f := newForms(d, region)
	undeletable := map[string]int{}
	set := leftover.Set{GeneratedAt: now.UTC(), Region: region, Buckets: []string{}, Roles: []string{}, Aliases: []leftover.Alias{}, Keys: []string{}, Undeletable: undeletable}

	for _, b := range inv.buckets {
		if f.bucket.MatchString(b) {
			set.Buckets = append(set.Buckets, b)
		} else {
			undeletable["s3-bucket"]++
		}
	}

	for _, r := range inv.roles {
		if f.role.MatchString(r) {
			set.Roles = append(set.Roles, r)
		} else {
			undeletable["iam-role"]++
		}
	}

	replica := map[string]bool{}
	pending := map[string]int{}

	for _, k := range inv.keys {
		if k.run == "" {
			undeletable["kms-key"]++

			continue
		}

		replica[k.id] = true

		switch {
		case k.state != d.ResidueKey.State:
			set.Keys = append(set.Keys, k.id)
		case !k.deletion.After(now):
			undeletable["kms-key"]++
		default:
			pending[k.run]++
			if pending[k.run] > d.Present["kms-key"] {
				undeletable["kms-key"]++
			}
		}
	}

	for _, name := range slices.Sorted(maps.Keys(targets)) {
		if f.alias.MatchString(name) && replica[targets[name]] {
			set.Aliases = append(set.Aliases, leftover.Alias{Name: name, Target: targets[name]})
		} else {
			undeletable["kms-alias"]++
		}
	}

	slices.Sort(set.Buckets)
	slices.Sort(set.Roles)
	slices.Sort(set.Keys)

	return set
}

// leftovers は、region の複製の余剰を照合で分け、消してよい識別子を作業ディレクトリの leftovers.json へ書きます。公開の面には
// 種類ごとの件数だけを出す。消さない余剰があれば NG（1）にするが、作業ファイルは書く —— 掃除は消せる分を消す。前の起動の
// 作業ファイルと結果は、run が resetLeftovers で先に消している。
func (j *job) leftovers() error {
	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	targets, err := aliasTargets(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	set := classify(j.decl, inv, targets, j.o.region, j.d.now())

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

// resetLeftovers は、前の起動の余剰の作業ファイルを消し、results/leftovers を2（判定できない）で置き直します。leftovers が
// 宣言を読む前に呼ぶ —— 途中で落ちた起動のあとに、掃除の driver が前の起動の余剰を読まない。
func resetLeftovers(d deps, work string) error {
	if err := d.remove(filepath.Join(work, leftover.File)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(errPrecondition, "前の余剰の作業ファイルを消せません")
	}

	return writeResult(d, work, leftover.Step, 2)
}
