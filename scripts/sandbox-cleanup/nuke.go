package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// globalRegion は、aws-nuke が IAM などの global の service を列挙する擬似のリージョン。
	globalRegion = "global"
	// promptDelay は、aws-nuke の --prompt-delay。aws-nuke が受ける下限の秒数。
	promptDelay = 3
	// maxWaitRetries と runSleepDelay は、削除の mode の aws-nuke の --max-wait-retries と --run-sleep-delay。libnuke v1.3.0 の
	// 削除の周（pkg/nuke/nuke.go の run）は、周ごとに runSleepDelay 眠り、消えるのを待つ資源が在り消し始めていない資源が無い
	// 周を数え、maxWaitRetries を超えた周で "max wait retries of <N> exceeded" の error を返す（aws-nuke は logrus.Fatal で
	// 終了 1）。既定の 0 は待ちを打ち切らない。待ちの眠りの上限は 36 × 5 秒 = 3 分で、周ごとの列挙を足しても、掃除の job の
	// timeout（30 分）の内に削除の後の照合と verdict が走る。S3Bucket の Remove の中の空にする処理と、消せない資源の周
	// （handleFailure が3周で打ち切る）は、この上限の外にある。
	maxWaitRetries = 36
	runSleepDelay  = "5s"
)

// nukeType は、aws-nuke の includes に入れる型と、照合の語彙の対応。dropOnDeny は、拒まれるとその資源が列挙の一覧から
// 落ちる補助の要求の operation（msgEnrichment の operation。無ければ空）。display は、aws-nuke が資源の行の name に付ける
// 接頭辞（S3Bucket の String() は "s3://<名前>" を返し、prop:Name は名前だけ。aws-nuke v3.69.1 の resources/s3-bucket.go）。
// silentDrop は、拒まれた資源を log を出さずに一覧から落とす型で、落とす前に呼んで拒まれる補助の要求の operation
// （S3Bucket の List は Bucket ごとに GetObjectLockConfiguration を呼び、拒否を警告の行に出して残し、続く GetBucketTagging
// が NoSuchTagSet 以外で失敗した Bucket を黙って落とす。同 resources/s3-bucket.go:46-131。常駐の Bucket は掃除の role の
// Deny で両方を拒まれる）。
type nukeType struct {
	name       string
	resource   string
	global     bool
	dropOnDeny string
	display    string
	silentDrop string
}

// ids は、余剰 s の、この型の消してよい識別子を返します。
func (t nukeType) ids(s leftover.Set) []string {
	return s.IDs(t.resource)
}

// nukeTypes は、aws-nuke に消させられる型。resource の集合は、種類の表（replica.Kinds）で消し方に nuke を持つ種類と
// 同じ。鍵（KMSKey）は入れない —— aws-nuke は削除の待機を7日に固定するので、鍵の削除の予約は掃除の driver が別の目的で行う。
var nukeTypes = []nukeType{
	{name: "S3Bucket", resource: "s3-bucket", display: "s3://", silentDrop: "GetObjectLockConfiguration"},
	{name: "IAMRole", resource: "iam-role", global: true, dropOnDeny: "GetRole"},
	{name: "KMSAlias", resource: "kms-alias"},
}

// includedTypes は、余剰 s の usecase で aws-nuke に消させる型（照合が消す側に list を置いた種類）を、nukeTypes の順で
// 返します。宣言に無い種類と、消し方が none の種類の型は入らない。
func includedTypes(s leftover.Set) []nukeType {
	var types []nukeType

	for _, t := range nukeTypes {
		if t.ids(s) != nil {
			types = append(types, t)
		}
	}

	return types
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

// buildConfig は、確認の記録と余剰から aws-nuke の設定を組みます。型ごとの filter は、余剰の識別子の完全一致の外を
// すべて残す。消させる型が無ければ errNoNukeTypes にする —— 空の includes は aws-nuke の全型になるので、その設定を
// どの経路でも書かない。
func buildConfig(g guardRecord, s leftover.Set) ([]byte, error) {
	types := includedTypes(s)
	if len(types) == 0 {
		return nil, errNoNukeTypes
	}

	filters := map[string][]nukeFilter{}
	includes := make([]string, 0, len(types))

	for _, t := range types {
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

// configFile と logFile は、-mode ごとの aws-nuke の設定と出力の、作業ディレクトリの非公開の置き場（0600）。
func configFile(mode string) string { return "nuke-" + mode + ".yaml" }

func logFile(mode string) string { return "nuke-" + mode + ".log" }

// nukeArgs は、aws-nuke を確認なしに、JSON の log で起動する引数。削除の flag（--no-dry-run）と、待ちの周の上限
// （maxWaitRetries・runSleepDelay）は mode が modeRemove のときだけ組み、ほかの mode は dry-run で起動する。alias の確認を
// 外す flag と、資格情報を profile の外から渡す flag はどの mode でも組まない。
func nukeArgs(config, profile, region, mode string) []string {
	args := []string{
		"run", "--config", config, "--no-prompt", "--prompt-delay", strconv.Itoa(promptDelay),
		"--log-format", "json", "--log-level", "info", "--profile", profile, "--default-region", region,
	}

	if mode == modeRemove {
		args = append(args, "--max-wait-retries", strconv.Itoa(maxWaitRetries), "--run-sleep-delay", runSleepDelay, "--no-dry-run")
	}

	return args
}

// readLeftovers は、照合の作業ファイルを leftover.Read で読み、余剰と、読んだバイト列の SHA-256（16進）を返します。
// leftover.Read の失敗は errPrecondition にする。
func readLeftovers(readFile func(string) ([]byte, error), work string, now time.Time) (leftover.Set, string, error) {
	s, raw, err := leftover.Read(readFile, work, now)
	if err != nil {
		return leftover.Set{}, "", xerrors.Join(errPrecondition, err)
	}

	sum := sha256.Sum256(raw)

	return s, hex.EncodeToString(sum[:]), nil
}

// readChecked は、確認の記録と余剰を読み、記録が recordTTL の内で -profile と同じ profile のもので、余剰のバイト列が
// guard の確かめたもの（確認の記録の SHA-256）と同じで、余剰の region が記録と同じことを確かめます。当たらなければ
// errPrecondition にする。
func (j *job) readChecked() (guardRecord, leftover.Set, error) {
	g, err := readGuard(j.d.readFile, j.o.work)
	if err != nil {
		return guardRecord{}, leftover.Set{}, xerrors.Join(errPrecondition, err)
	}

	if age := j.d.now().Sub(g.CheckedAt); age < 0 || age > recordTTL {
		return guardRecord{}, leftover.Set{}, xerrors.Wrap(errPrecondition, "確認の記録がこの job のものでない（古いか、時刻が先）")
	}

	if g.Profile != j.o.profile {
		return guardRecord{}, leftover.Set{}, xerrors.Wrap(errPrecondition, "-profile が確認の記録の profile と違います")
	}

	s, digest, err := readLeftovers(j.d.readFile, j.o.work, j.d.now())
	if err != nil {
		return guardRecord{}, leftover.Set{}, err
	}

	if digest != g.LeftoversSHA256 {
		return guardRecord{}, leftover.Set{}, xerrors.Wrap(errPrecondition, "余剰の作業ファイルが guard の確かめたものと違います")
	}

	if s.Region != g.Region {
		return guardRecord{}, leftover.Set{}, xerrors.Wrap(errPrecondition, "余剰の region が確認の記録の region と違います")
	}

	return g, s, nil
}

// nuke は、確認の記録と余剰を読み、aws-nuke の設定を組んで -mode で起動します。dry-run は消すとした識別子の集合を型ごとに
// 余剰と照らす。remove は、起動の前に removable の前提を確かめ、3つの型の余剰が0件なら起動しない。前提が当たらなければ、
// 起動せずに errPrecondition にする。
func (j *job) nuke() error {
	g, s, err := j.readChecked()
	if err != nil {
		return err
	}

	remove := j.o.nukeMode == modeRemove
	types := includedTypes(s)

	if len(types) == 0 {
		if remove {
			if err := j.precedingPassed(); err != nil {
				return err
			}
		}

		j.r.ok("aws-nuke に消させる種類が無い usecase なので、aws-nuke を起動しない", publicdiag.Field{Name: "count", Value: "0"})

		return nil
	}

	config, err := buildConfig(g, s)
	if err != nil {
		return err
	}

	if remove {
		if err := j.removable(config); err != nil {
			return err
		}

		if n := nukeTargets(s); n == 0 {
			j.r.ok("消す余剰（Bucket・role・alias）が0件なので、aws-nuke を起動しない", publicdiag.Field{Name: "count", Value: "0"})

			return nil
		}
	}

	configPath := filepath.Join(j.o.work, configFile(j.o.nukeMode))
	if err := j.writePrivate(configPath, config); err != nil {
		return err
	}

	res, err := j.d.nuke(j.o.awsNuke, nukeArgs(configPath, g.Profile, g.Region, j.o.nukeMode)...)
	if err != nil {
		return err
	}

	j.r.ok(fmt.Sprintf("aws-nuke を %s で起動した（型 %d・リージョン %d）", j.o.nukeMode, len(types), len(nukeRegions(s))))

	if err := j.writePrivate(filepath.Join(j.o.work, logFile(j.o.nukeMode)), append(append([]byte{}, res.stdout...), res.stderr...)); err != nil {
		return err
	}

	out := parseNukeOutput(append(splitLines(res.stdout), splitLines(res.stderr)...), s.Region, remove, types)

	if remove {
		return j.judgeRemoval(out, s, res.code)
	}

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

// removable は、削除の起動の前提を確かめます。guard と dry-run の結果が 0 で、config（確認の記録と余剰から組み直した
// 設定）が dry-run の設定のファイルとバイト列で同じでなければ errPrecondition にする —— 削除は、同じ入力で集合の一致を
// 確かめた dry-run の後にだけ起動する。
func (j *job) removable(config []byte) error {
	if err := j.precedingPassed(); err != nil {
		return err
	}

	dryRun, err := j.d.readFile(filepath.Join(j.o.work, configFile(modeDryRun)))
	if err != nil {
		return xerrors.Wrap(errPrecondition, "dry-run の設定のファイルを読めません")
	}

	if !bytes.Equal(dryRun, config) {
		return xerrors.Wrap(errPrecondition, "組み直した設定が dry-run の設定と違います")
	}

	return nil
}

// precedingPassed は、guard と dry-run の結果が 0 であることを確かめます。どちらかが 0 でなければ errPrecondition にする。
func (j *job) precedingPassed() error {
	for _, step := range []string{stepGuard, stepDryRun} {
		if err := requireResult(j.d.readFile, j.o.work, step, 0); err != nil {
			return err
		}
	}

	return nil
}

// nukeTargets は、aws-nuke に消させる余剰（includes の型の識別子）の件数。鍵は数えない。
func nukeTargets(s leftover.Set) int {
	n := 0
	for _, t := range includedTypes(s) {
		n += len(t.ids(s))
	}

	return n
}

// compare は、型ごとに dry-run が消すとした識別子の集合を、余剰の集合と照らした行を出します。
func (j *job) compare(out nukeOutput, s leftover.Set) {
	for _, t := range includedTypes(s) {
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
