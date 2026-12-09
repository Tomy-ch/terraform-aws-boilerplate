package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// reportFile は、leftovers-report が -out へ書く、非公開の報告の名前。
const reportFile = "leftovers-report.json"

// leftoversReport は、残留の資源を特定するための非公開の報告（ADR-0401 決定16）。
type leftoversReport struct {
	Leftovers   leftover.Set `json:"leftovers"`
	Undeletable []held       `json:"undeletable"`
}

// leftoversReport は、照合と同じ列挙と分類で、消してよい余剰と消さない余剰の識別子と理由を、-out のディレクトリ
// （privateDir）の reportFile（0600）へ書きます。公開の面（端末）には種類ごとの件数と報告の path だけを出し、消さない余剰が
// あれば NG にする。aws は読み取りだけを起動する。置き場（privateDir）を確かめた後、呼び出し元のアカウント（sandboxCaller）を
// 確かめる前に、前の報告を消す —— 呼び出し元の確かめか、列挙か、書き込みが失敗した起動は、前の起動の報告を固定の path に
// 残さない。
func (j *job) leftoversReport() error {
	if err := j.privateDir(j.o.out); err != nil {
		return err
	}

	path := filepath.Join(j.o.out, reportFile)
	if err := j.d.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(replica.ErrPrecondition, "前の報告を消せません")
	}

	// 報告は、1つの region の列挙と分類で組む。ほかの置き場を見ないまま、報告を「余剰なし」にしない。
	if places := j.decl.Places(j.o.region); len(places) != 1 || places[0] != j.o.region {
		return xerrors.Wrap(replica.ErrPrecondition, "資源の置き場が run の region の1つでない usecase は、この入口で報告できません")
	}

	if err := j.sandboxCaller(); err != nil {
		return err
	}

	inv, err := enumerate(j.d.aws, j.decl, j.o.region, memberVPCs(nil, ""))
	if err != nil {
		return err
	}

	set, kept := classify(j.decl, inv, inv.targets, j.o.region, j.d.now())
	if kept == nil {
		kept = []held{}
	}

	raw, err := json.MarshalIndent(leftoversReport{Leftovers: set, Undeletable: kept}, "", "  ")
	if err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "報告を組めません")
	}

	if err := j.d.writeFile(path, append(raw, '\n'), 0o600); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "報告を書けません")
	}

	for _, t := range j.decl.DeclaredKinds() {
		j.r.OK("消してよい余剰", residueFields(t, "", len(set.IDs(t)))...)
	}

	for _, t := range j.decl.DeclaredKinds() {
		if n := set.Undeletable[t]; n > 0 {
			j.r.Fail("消さない余剰（識別子と理由は報告にある）", residueFields(t, "", n)...)
		}
	}

	// 所有者の端末にだけ出す報告の path なので、公開の面の形の検査に通さない。
	fmt.Fprintln(j.local, "報告: "+path)

	// 報告は正の対照を持たない。空の一覧を受ける種類の空は、別の region を指した起動や、拒否が黙って空にした列挙と区別できない。
	unproven := false

	for _, name := range j.decl.DeclaredKinds() {
		k, _ := replica.LookupKind(name)

		if k.EmptyOK && inv.listed(k.Name)+len(inv.found(k.Name)) == 0 {
			j.r.Line("⚠️ 空の列挙を「残っていない」と数えない（この報告は正の対照を持たない）", residueFields(k.Name, "", 0))

			unproven = true
		}
	}

	if unproven {
		j.r.Line("⚠️ 空の列挙は、残っていないことを示さない。検証の run の residue の結果を見る", nil)

		return errUnproven
	}

	return nil
}

// privateDir は、dir を 0700 で作り、それが symlink でないディレクトリで、所有者のほかに権限を開いていないことを
// 確かめます。当たらなければ replica.ErrPrecondition にする（在るディレクトリの権限は mkdir が変えない）。
func (j *job) privateDir(dir string) error {
	if err := j.d.mkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(replica.ErrPrecondition, "報告の置き場を作れません")
	}

	info, err := j.d.lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return xerrors.Wrap(replica.ErrPrecondition, "報告の置き場が、所有者だけが入れるディレクトリ（0700）でない")
	}

	return nil
}

// sandboxCaller は、呼び出し元のアカウントの ID（sts get-caller-identity）と account alias（iam list-account-aliases）を
// 読み、alias がちょうど1つで `<-resident>-sandbox-<その ID>` であることを確かめます。当たらなければ replica.ErrPrecondition、
// 読めない応答は replica.ErrResponse、要求の失敗はそのまま返す。
func (j *job) sandboxCaller() error {
	raw, err := j.d.aws("sts", "get-caller-identity", "--output", "json")
	if err != nil {
		return err
	}

	var caller struct {
		Account string `json:"Account"`
	}
	if err := json.Unmarshal(raw, &caller); err != nil || !replica.AccountPattern.MatchString(caller.Account) {
		return xerrors.Wrap(replica.ErrResponse, "sts get-caller-identity")
	}

	raw, err = j.d.aws("iam", "list-account-aliases", "--output", "json")
	if err != nil {
		return err
	}

	var aliases struct {
		AccountAliases *[]string `json:"AccountAliases"`
	}
	if err := json.Unmarshal(raw, &aliases); err != nil || aliases.AccountAliases == nil {
		return xerrors.Wrap(replica.ErrResponse, "iam list-account-aliases")
	}

	if want := j.o.resident + "-" + replicaEnv + "-" + caller.Account; len(*aliases.AccountAliases) != 1 || (*aliases.AccountAliases)[0] != want {
		return xerrors.Wrap(replica.ErrPrecondition, "呼び出し元のアカウントが検証の器でない（account alias が、-resident・検証の器の env・呼び出し元のアカウントの ID から組んだ1つだけでない）")
	}

	return nil
}
