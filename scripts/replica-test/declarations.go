package main

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// リポジトリの中の、宣言と、それと突き合わせる正本の置き場。
const (
	declarationsDir = "scripts/replica-test/expected"
	policyDeclFile  = "conftest/plan/decl.json"
	versionsUsecase = "state-backend"
)

// stateBackendCounts は、state-backend の fixture が作る資源の、種類ごとの数。宣言と fixture が同じ種類を落とすと、列挙・
// 照合・残りの検出が一緒に消えるので、種類と数の下限をここに持ち、実物の宣言と照らす。
var stateBackendCounts = map[string]int{"s3-bucket": 3, "kms-key": 2, "kms-alias": 2, "iam-role": 4}

// declarations は、リポジトリ -repo の期待残存の宣言の全部を読み、宣言どうしと、ほかの正本との食い違いを確かめます
// （写しと正本のずれの検査）。aws も terraform も起動しない。
//
//   - 宣言が1件も無いか、置き場に .json の宣言でないものが在るか、読めない宣言が在れば、判定できない（2）
//   - file の名前は `<usecase>.json`
//   - 接頭辞は、互いに同じでも前方一致でもない（短いほうの複製の project の形が、長いほうの run の名前を受ける）
//   - 接頭辞は、IAM の文を組む表の写し（Policy Test の宣言の replica_usecases）と、usecase ごとに同じ
//   - usecase の集合は、ci.mk の検証の入口と掃除の入口の usecase の集合と同じ
//   - usecase の検証の fixture の directory が在る
//   - 版を消す destroy の3段を宣言できるのは state-backend だけ（記録が無いときに run の接頭辞の Bucket を列挙して消す段）
//   - state-backend の宣言は、stateBackendCounts の種類と数を持つ
func (j *job) declarations() error {
	dir := filepath.Join(j.o.repo, declarationsDir)

	entries, err := j.d.readDir(dir)
	if err != nil {
		return xerrors.Wrap(errPrecondition, "期待残存の宣言の置き場を読めません")
	}

	var decls []declaration

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			return xerrors.Wrap(errPrecondition, "期待残存の宣言の置き場に、.json の宣言でないものが在ります")
		}

		d, err := readDeclaration(j.d.readFile, filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}

		if e.Name() != d.Usecase+".json" {
			j.r.fail("宣言の file の名前が <usecase>.json でない: " + d.Usecase)
		}

		decls = append(decls, d)
	}

	if len(decls) == 0 {
		return xerrors.Wrap(errPrecondition, "期待残存の宣言が1件もありません")
	}

	if a, b := replica.PrefixCollision(decls); a != "" {
		j.r.fail("宣言の接頭辞が、同じか、片方が他方の前方一致: " + a + " と " + b)
	}

	prefixes := map[string]string{}

	for _, d := range decls {
		prefixes[d.Usecase] = d.NamePrefix

		j.checkDeclaration(d)
	}

	if err := j.checkPolicyPrefixes(prefixes); err != nil {
		return err
	}

	if err := j.checkEntries(slices.Sorted(maps.Keys(prefixes))); err != nil {
		return err
	}

	if !j.r.ng {
		j.r.ok("期待残存の宣言は、互いにも、IAM の接頭辞の表・ci.mk の入口・fixture とも食い違わない: " + strings.Join(slices.Sorted(maps.Keys(prefixes)), " "))
	}

	return nil
}

// checkDeclaration は、1つの宣言について、fixture の directory と、destroy の段と、state-backend の種類の下限を確かめます。
func (j *job) checkDeclaration(d declaration) {
	if _, err := j.d.readDir(filepath.Join(j.o.repo, "usecases", d.Usecase, "tests", "integration", "replica")); err != nil {
		j.r.fail("usecase の検証の fixture（usecases/<usecase>/tests/integration/replica）が無い: " + d.Usecase)
	}

	if d.Usecase != versionsUsecase {
		if d.DestroysVersions() {
			j.r.fail("版を消す destroy の3段を宣言できるのは " + versionsUsecase + " だけ: " + d.Usecase)
		}

		return
	}

	counts := map[string]int{}
	for kind := range d.Kinds {
		counts[kind] = d.Count(kind)
	}

	if !maps.Equal(counts, stateBackendCounts) {
		j.r.fail("state-backend の宣言の種類と数が、fixture が作る資源（Bucket 3・鍵 2・alias 2・role 4）と違う")
	}
}

// checkPolicyPrefixes は、宣言の usecase ごとの接頭辞が、Policy Test の宣言（IAM の文を組む表の写し）と同じことを
// 確かめます。Policy Test の宣言を読めないか、表が無ければ errPrecondition にする。
func (j *job) checkPolicyPrefixes(prefixes map[string]string) error {
	raw, err := j.d.readFile(filepath.Join(j.o.repo, policyDeclFile))
	if err != nil {
		return xerrors.Wrap(errPrecondition, policyDeclFile+" を読めません")
	}

	var body struct {
		PolicyPlan struct {
			DeploymentIdentity struct {
				ReplicaUsecases map[string]struct {
					Prefix string `json:"prefix"`
				} `json:"replica_usecases"`
			} `json:"deployment_identity"`
		} `json:"policy_plan"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.PolicyPlan.DeploymentIdentity.ReplicaUsecases) == 0 {
		return xerrors.Wrap(errPrecondition, policyDeclFile+" の deployment_identity.replica_usecases を読めません")
	}

	policy := map[string]string{}
	for usecase, v := range body.PolicyPlan.DeploymentIdentity.ReplicaUsecases {
		policy[usecase] = v.Prefix
	}

	if !maps.Equal(policy, prefixes) {
		j.r.fail("宣言の usecase と接頭辞が、" + policyDeclFile + " の deployment_identity.replica_usecases と違う")
	}

	return nil
}

// checkEntries は、宣言の usecase の集合が、ci.mk の検証の入口と掃除の入口の usecase の集合と同じことを確かめます。
// ci.mk を読めなければ errPrecondition にする。
func (j *job) checkEntries(usecases []string) error {
	entries, err := j.d.ciEntries(j.o.repo)
	if err != nil {
		return xerrors.Wrap(errPrecondition, "ci.mk の入口を読めません")
	}

	for _, kind := range []string{cientry.Test, cientry.Cleanup} {
		var got []string

		for _, e := range entries {
			if e.Kind.Name == kind {
				got = append(got, e.Usecase)
			}
		}

		slices.Sort(got)

		if !slices.Equal(got, usecases) {
			j.r.fail("宣言の usecase の集合が、ci.mk の ci-" + kind + "-<env>-<usecase> の入口の usecase と違う")
		}
	}

	return nil
}
