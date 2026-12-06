package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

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
// （所有者だけが入れる 0700）の reportFile（0600）へ書きます。公開の面（端末）には種類ごとの件数と報告の path だけを出し、
// 消さない余剰があれば NG にする。aws は読み取りだけを起動する。-out が所有者のほかに開いたディレクトリか、ディレクトリで
// なければ書かない。置き場を確かめた後、列挙の前に前の報告を消す —— 呼び出し元が sandbox でないか、列挙か書き込みが
// 失敗した起動は、前の起動の報告を固定の path に残さない。呼び出し元のアカウントが sandbox（account alias が
// `<-resident>-sandbox-<アカウントの ID>` の1つだけ）でなければ、列挙せずに errPrecondition にする。
func (j *job) leftoversReport() error {
	if err := j.privateDir(j.o.out); err != nil {
		return err
	}

	path := filepath.Join(j.o.out, reportFile)
	if err := j.d.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(errPrecondition, "前の報告を消せません")
	}

	if err := j.sandboxCaller(); err != nil {
		return err
	}

	inv, err := enumerate(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	targets, err := aliasTargets(j.d.aws, j.decl, j.o.region)
	if err != nil {
		return err
	}

	set, kept := classify(j.decl, inv, targets, j.o.region, j.d.now())
	if kept == nil {
		kept = []held{}
	}

	raw, err := json.MarshalIndent(leftoversReport{Leftovers: set, Undeletable: kept}, "", "  ")
	if err != nil {
		return xerrors.Wrap(errPrecondition, "報告を組めません")
	}

	if err := j.d.writeFile(path, append(raw, '\n'), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "報告を書けません")
	}

	counts := map[string]int{"s3-bucket": len(set.Buckets), "iam-role": len(set.Roles), "kms-alias": len(set.Aliases), "kms-key": len(set.Keys)}
	for _, t := range resourceTypes {
		j.r.ok("消してよい余剰", residueFields(t, "", counts[t])...)
	}

	for _, t := range resourceTypes {
		if n := set.Undeletable[t]; n > 0 {
			j.r.fail("消さない余剰（識別子と理由は報告にある）", residueFields(t, "", n)...)
		}
	}

	fmt.Fprintln(j.r.out, "報告: "+path)

	return nil
}

// privateDir は、dir を 0700 で作り、それが symlink でないディレクトリで、所有者のほかに権限を開いていないことを
// 確かめます。当たらなければ errPrecondition にする（在るディレクトリの権限は mkdir が変えない）。
func (j *job) privateDir(dir string) error {
	if err := j.d.mkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "報告の置き場を作れません")
	}

	info, err := j.d.lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return xerrors.Wrap(errPrecondition, "報告の置き場が、所有者だけが入れるディレクトリ（0700）でない")
	}

	return nil
}

// sandboxCaller は、呼び出し元のアカウントの ID（sts get-caller-identity）と account alias（iam list-account-aliases）を
// 読み、alias がちょうど1つで `<-resident>-sandbox-<その ID>` であることを確かめます。当たらなければ errPrecondition、
// 読めない応答は errResponse、要求の失敗はそのまま返す。
func (j *job) sandboxCaller() error {
	raw, err := j.d.aws("sts", "get-caller-identity", "--output", "json")
	if err != nil {
		return err
	}

	var caller struct {
		Account string `json:"Account"`
	}
	if err := json.Unmarshal(raw, &caller); err != nil || !accountPattern.MatchString(caller.Account) {
		return xerrors.Wrap(errResponse, "sts get-caller-identity")
	}

	raw, err = j.d.aws("iam", "list-account-aliases", "--output", "json")
	if err != nil {
		return err
	}

	var aliases struct {
		AccountAliases *[]string `json:"AccountAliases"`
	}
	if err := json.Unmarshal(raw, &aliases); err != nil || aliases.AccountAliases == nil {
		return xerrors.Wrap(errResponse, "iam list-account-aliases")
	}

	if want := j.o.resident + "-" + replicaEnv + "-" + caller.Account; len(*aliases.AccountAliases) != 1 || (*aliases.AccountAliases)[0] != want {
		return xerrors.Wrap(errPrecondition, "呼び出し元のアカウントが検証の器でない（account alias が、-resident・検証の器の env・呼び出し元のアカウントの ID から組んだ1つだけでない）")
	}

	return nil
}
