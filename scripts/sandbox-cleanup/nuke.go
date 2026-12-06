package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// nukeConfigFile と nukeLogFile は、aws-nuke の設定と出力の、作業ディレクトリの非公開の置き場（0600）。
	nukeConfigFile = "nuke-" + modeDryRun + ".yaml"
	nukeLogFile    = "nuke-" + modeDryRun + ".log"
	// globalRegion は、aws-nuke が IAM などの global の service を列挙する擬似のリージョン。
	globalRegion = "global"
	// promptDelay は、aws-nuke の --prompt-delay。aws-nuke が受ける下限の秒数。
	promptDelay = 3
)

// nukeType は、aws-nuke の includes に入れる型と、照合の語彙と、余剰の識別子の取り出し方と、その型を列挙する
// aws-nuke のリージョン（S3 と KMS は宣言の region、IAM は global）と、拒まれるとその資源を一覧から落とす列挙の補助の
// 要求の operation（msgEnrichment の operation。無ければ空）と、aws-nuke が資源の行の name に付ける接頭辞（S3Bucket の
// String() は "s3://<名前>" を返し、prop:Name は名前だけ。aws-nuke v3.69.1 の resources/s3-bucket.go）と、拒まれた資源を
// log を出さずに一覧から落とす型で、落とす前に呼んで拒まれる補助の要求の operation（S3Bucket の List は Bucket ごとに
// GetObjectLockConfiguration を呼び、拒否を警告の行に出して残し、続く GetBucketTagging が NoSuchTagSet 以外で失敗した
// Bucket を黙って落とす。同 resources/s3-bucket.go:46-131。常駐の Bucket は掃除の role の Deny で両方を拒まれる）。
type nukeType struct {
	name       string
	resource   string
	global     bool
	dropOnDeny string
	display    string
	silentDrop string
	ids        func(leftover.Set) []string
}

// nukeTypes は、includes の型。空にしない（空の includes は aws-nuke の全型になる）。鍵（KMSKey）は入れない —— aws-nuke は
// 削除の待機を7日に固定するので、鍵の削除の予約は掃除の driver が別の目的で行う。
var nukeTypes = []nukeType{
	{name: "S3Bucket", resource: "s3-bucket", display: "s3://", silentDrop: "GetObjectLockConfiguration", ids: func(s leftover.Set) []string { return s.Buckets }},
	{name: "IAMRole", resource: "iam-role", global: true, dropOnDeny: "GetRole", ids: func(s leftover.Set) []string { return s.Roles }},
	{name: "KMSAlias", resource: "kms-alias", ids: func(s leftover.Set) []string {
		names := make([]string, 0, len(s.Aliases))
		for _, a := range s.Aliases {
			names = append(names, a.Name)
		}

		return names
	}},
}

// nukeConfig は、aws-nuke（ekristen 版 v3.69.1）の設定の、この driver が書く欄だけ。
type nukeConfig struct {
	Regions        []string               `yaml:"regions"`
	Blocklist      []string               `yaml:"blocklist"`
	BlocklistTerms []string               `yaml:"blocklist-terms"`
	ResourceTypes  nukeResourceTypes      `yaml:"resource-types"`
	Accounts       map[string]nukeAccount `yaml:"accounts"`
}

type nukeResourceTypes struct {
	Includes []string `yaml:"includes"`
}

type nukeAccount struct {
	Filters map[string][]nukeFilter `yaml:"filters"`
}

// nukeFilter は、libnuke の filter。type In を invert すると、property の値が values に無い資源が filter に当たり、
// 消す対象から外れる（残る）。values が空なら、その型はすべて残る。
type nukeFilter struct {
	Property string   `yaml:"property"`
	Type     string   `yaml:"type"`
	Values   []string `yaml:"values"`
	Invert   bool     `yaml:"invert"`
}

// buildConfig は、確認の記録と余剰から aws-nuke の設定を組みます。accounts は sandbox の1件、blocklist と blocklist-terms
// は確認の記録のもの、regions は余剰の region と global、型ごとの filter は余剰の識別子の完全一致の外をすべて残す。
func buildConfig(g guardRecord, s leftover.Set) ([]byte, error) {
	filters := map[string][]nukeFilter{}
	includes := make([]string, 0, len(nukeTypes))

	for _, t := range nukeTypes {
		includes = append(includes, t.name)
		filters[t.name] = []nukeFilter{{Property: "Name", Type: "In", Values: append([]string{}, t.ids(s)...), Invert: true}}
	}

	raw, err := yaml.Marshal(nukeConfig{
		Regions:        nukeRegions(s),
		Blocklist:      g.Blocklist,
		BlocklistTerms: g.BlocklistTerms,
		ResourceTypes:  nukeResourceTypes{Includes: includes},
		Accounts:       map[string]nukeAccount{g.Account: {Filters: filters}},
	})
	if err != nil {
		return nil, xerrors.Wrap(errPrecondition, "aws-nuke の設定を組めません")
	}

	return raw, nil
}

// nukeRegions は、aws-nuke に列挙させるリージョン。余剰の region と、global の service の擬似のリージョンだけで、
// all を書かない。
func nukeRegions(s leftover.Set) []string {
	return []string{s.Region, globalRegion}
}

// nukeArgs は、aws-nuke を dry-run で、確認なしに、JSON の log で起動する引数。削除（--no-dry-run）と alias の確認を
// 外す flag と、資格情報を profile の外から渡す flag は組まない。
func nukeArgs(config, profile, region string) []string {
	return []string{
		"run", "--config", config, "--no-prompt", "--prompt-delay", strconv.Itoa(promptDelay),
		"--log-format", "json", "--log-level", "info", "--profile", profile, "--default-region", region,
	}
}

// readLeftovers は、照合の結果が leftoversDone に当たることを確かめてから、作業ディレクトリの余剰の作業ファイルを読み、
// 余剰と、読んだバイト列の SHA-256（16進）を返します。結果が当たらないか、ファイルが無いか読めないか、照合が分けた時刻が
// now から recordTTL より古いか now より先なら errPrecondition にする —— 照合が前の作業ファイルを消す前に落ちた起動の
// あとに、前の起動のファイルを読まない。
func readLeftovers(readFile func(string) ([]byte, error), work string, now time.Time) (leftover.Set, string, error) {
	if err := leftoversDone(readFile, work); err != nil {
		return leftover.Set{}, "", err
	}

	raw, err := readFile(filepath.Join(work, leftover.File))
	if err != nil {
		return leftover.Set{}, "", xerrors.Wrap(errPrecondition, "余剰の作業ファイルを読めません")
	}

	s, err := leftover.Parse(raw)
	if err != nil {
		return leftover.Set{}, "", xerrors.Join(errPrecondition, err)
	}

	if age := now.Sub(s.GeneratedAt); age < 0 || age > recordTTL {
		return leftover.Set{}, "", xerrors.Wrap(errPrecondition, "余剰の作業ファイルがこの job のものでない（古いか、時刻が先）")
	}

	sum := sha256.Sum256(raw)

	return s, hex.EncodeToString(sum[:]), nil
}

// leftoversDone は、照合が results/leftovers に書いた結果が 0 か 1（作業ファイルを書き終えた）かを確かめます。無いか、
// それ以外の値なら errPrecondition にする —— 照合が途中で落ちた起動の作業ファイルを読まない。
func leftoversDone(readFile func(string) ([]byte, error), work string) error {
	raw, err := readFile(filepath.Join(work, resultsDir, leftover.Step))
	if err != nil {
		return xerrors.Wrap(errPrecondition, "照合の結果を読めません")
	}

	if v := strings.TrimSpace(string(raw)); v != "0" && v != "1" {
		return xerrors.Wrap(errPrecondition, "照合が作業ファイルを書き終えていません（結果が 0 か 1 でない）")
	}

	return nil
}

// nuke は、確認の記録と余剰を読み、aws-nuke を dry-run で起動して、消すとした識別子の集合を型ごとに余剰と照らします。
// 余剰の作業ファイルのバイト列が、guard が確かめたもの（確認の記録の SHA-256）と違えば、起動せずに errPrecondition にする。
func (j *job) nuke() error {
	g, err := readGuard(j.d.readFile, j.o.work)
	if err != nil {
		return xerrors.Join(errPrecondition, err)
	}

	if age := j.d.now().Sub(g.CheckedAt); age < 0 || age > recordTTL {
		return xerrors.Wrap(errPrecondition, "確認の記録がこの job のものでない（古いか、時刻が先）")
	}

	if g.Profile != j.o.profile {
		return xerrors.Wrap(errPrecondition, "-profile が確認の記録の profile と違います")
	}

	s, digest, err := readLeftovers(j.d.readFile, j.o.work, j.d.now())
	if err != nil {
		return err
	}

	if digest != g.LeftoversSHA256 {
		return xerrors.Wrap(errPrecondition, "余剰の作業ファイルが guard の確かめたものと違います")
	}

	if s.Region != g.Region {
		return xerrors.Wrap(errPrecondition, "余剰の region が確認の記録の region と違います")
	}

	config, err := buildConfig(g, s)
	if err != nil {
		return err
	}

	configPath := filepath.Join(j.o.work, nukeConfigFile)
	if err := j.writePrivate(configPath, config); err != nil {
		return err
	}

	res, err := j.d.nuke(j.o.awsNuke, nukeArgs(configPath, g.Profile, g.Region)...)
	if err != nil {
		return err
	}

	j.r.ok(fmt.Sprintf("aws-nuke を dry-run で起動した（型 %d・リージョン %d）", len(nukeTypes), len(nukeRegions(s))))

	if err := j.writePrivate(filepath.Join(j.o.work, nukeLogFile), append(append([]byte{}, res.stdout...), res.stderr...)); err != nil {
		return err
	}

	out := parseNukeOutput(append(splitLines(res.stdout), splitLines(res.stderr)...), s.Region)

	j.compare(out, s)

	undecided := out.report(j.r, s)

	if res.code != 0 {
		j.r.fail("aws-nuke が 0 でない終了コードで終えた", publicdiag.Field{Name: "exit", Value: strconv.Itoa(res.code)})

		undecided = true
	}

	if undecided {
		return errNukeOutput
	}

	return nil
}

// compare は、型ごとに dry-run が消すとした識別子の集合を、余剰の集合と照らした行を出します。
func (j *job) compare(out nukeOutput, s leftover.Set) {
	for _, t := range nukeTypes {
		want := t.ids(s)
		got := out.remove[t.name]

		extra := len(slices.DeleteFunc(slices.Clone(got), func(id string) bool { return slices.Contains(want, id) }))
		missing := len(slices.DeleteFunc(slices.Clone(want), func(id string) bool { return slices.Contains(got, id) }))
		count := publicdiag.Field{Name: "count", Value: strconv.Itoa(len(got))}
		kind := []publicdiag.Field{{Name: "kind", Value: "residue"}, {Name: "resource", Value: t.resource}, count}

		if extra == 0 && missing == 0 {
			j.r.ok(fmt.Sprintf("%s: 列挙 %d 件のうち、dry-run が消すとしたものが余剰の集合と一致する", t.resource, out.listed[t.name]), kind...)

			continue
		}

		j.r.fail(fmt.Sprintf("%s: dry-run が消すとしたものが余剰の集合と違う（余剰に無いもの %d・dry-run に無いもの %d）", t.resource, extra, missing), kind...)
	}
}

// writePrivate は、path を消してから 0600 で書きます（在るファイルへの書き込みは権限を変えない）。
func (j *job) writePrivate(path string, raw []byte) error {
	if err := j.d.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return xerrors.Wrap(errPrecondition, "作業ディレクトリの前のファイルを消せません")
	}

	if err := j.d.writeFile(path, raw, 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "作業ディレクトリへ書けません")
	}

	return nil
}
