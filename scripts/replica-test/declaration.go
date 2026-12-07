package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// maxProject は、複製の project の長さの上限（state-backend の README の sandbox の16文字）。
const maxProject = 16

// resourceTypes は、照合が数える資源の種類。publicdiag の resource の欄の語彙と同じ。
var resourceTypes = []string{"s3-bucket", "kms-key", "kms-alias", "iam-role"}

var (
	usecasePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	prefixPattern  = regexp.MustCompile(`^[a-z]{2,8}$`)
	tagKeyPattern  = regexp.MustCompile(`^[a-z]+:[a-z]+$`)

	errDeclaration = xerrors.New("❌ 期待残存の宣言を読めません")
)

// declaration は、1つのユースケースの複製の期待残存の宣言（ADR-0401 決定16 の識別子・状態・期限）。
type declaration struct {
	Usecase    string         `json:"usecase"`
	NamePrefix string         `json:"name_prefix"`
	RunTag     string         `json:"run_tag"`
	UsecaseTag string         `json:"usecase_tag"`
	Present    map[string]int `json:"present"`
	ResidueKey residueKey     `json:"residue_key"`
}

// residueKey は、destroy の後に残ってよい鍵の状態と、削除の予定日の窓。
type residueKey struct {
	State             string `json:"state"`
	DeletionAfterDays int    `json:"deletion_after_days"`
	ToleranceHours    int    `json:"tolerance_hours"`
}

// readDeclaration は、path の宣言を読みます。知らない欄、2つ目の値、欠けた欄と範囲の外の値を errDeclaration にする。
func readDeclaration(readFile func(string) ([]byte, error), path string) (declaration, error) {
	raw, err := readFile(path)
	if err != nil {
		return declaration{}, xerrors.Wrap(errDeclaration, path)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var d declaration
	if err := dec.Decode(&d); err != nil {
		return declaration{}, xerrors.Wrap(errDeclaration, path)
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return declaration{}, xerrors.Wrap(errDeclaration, path+": 値が2つ以上あります")
	}

	if reason := d.invalid(); reason != "" {
		return declaration{}, xerrors.Wrap(errDeclaration, path+": "+reason)
	}

	return d, nil
}

// invalid は、宣言の欄が形と範囲に当たらない理由を返します。当たれば空文字を返す。
func (d declaration) invalid() string {
	switch {
	case !usecasePattern.MatchString(d.Usecase):
		return "usecase"
	case !prefixPattern.MatchString(d.NamePrefix):
		return "name_prefix"
	case !tagKeyPattern.MatchString(d.RunTag), !tagKeyPattern.MatchString(d.UsecaseTag), d.RunTag == d.UsecaseTag:
		return "run_tag と usecase_tag"
	case len(d.Present) == 0:
		return "present が空です（正の対照が何も見ません）"
	case d.ResidueKey.State != "PendingDeletion":
		// destroy の後の鍵が取れる状態は削除待ちだけで、ほかの状態を期待残存にすると、消えていない鍵を通す。
		return "residue_key.state は PendingDeletion だけを受けます"
	case d.ResidueKey.DeletionAfterDays < 7 || d.ResidueKey.DeletionAfterDays > 30:
		return "residue_key.deletion_after_days は 7 から 30（KMS の削除の猶予の範囲）"
	case d.ResidueKey.ToleranceHours < 1 || d.ResidueKey.ToleranceHours > 72:
		return "residue_key.tolerance_hours は 1 から 72"
	}

	for k, n := range d.Present {
		if !slices.Contains(resourceTypes, k) || n < 1 || n > 99 {
			return "present の " + k
		}
	}

	return ""
}

// keyTags は、照合が鍵の所有の根拠にする tag の key と値の形。掃除の driver は作業ファイルからこれを読み、鍵の削除の予約の
// 直前に鍵の tag を照らす。run の値の形は runPattern と同じ。
func (d declaration) keyTags() leftover.Tags {
	return leftover.Tags{RunKey: d.RunTag, RunPrefix: d.NamePrefix, RunMaxLength: maxProject, UsecaseKey: d.UsecaseTag, Usecase: d.Usecase}
}

func (d declaration) runPattern() *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^%s[0-9a-z]{2,%d}$`, d.NamePrefix, maxProject-len(d.NamePrefix)))
}
