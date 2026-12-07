// Package leftover は、実環境テストの照合（scripts/replica-test の leftovers）が余剰とした複製の識別子と、鍵の所有の根拠の
// tag の key と値の形を、掃除の driver（scripts/sandbox-cleanup）と削除の後の照合（scripts/replica-test の postcheck）へ
// 渡す作業ファイルの形と、その読み方です（ADR-0401 決定16、ADR-0702 決定26）。作業ファイルは非公開の作業ディレクトリにだけ置き、公開の面へ出さない。
package leftover

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// File は、照合が作業ディレクトリへ書き、掃除の driver が読む作業ファイルの名前。
	File = "leftovers.json"
	// Step は、照合が作業ディレクトリの results/ へ書く結果の名前。掃除の driver の verdict と、作業ファイルを読む目的が読む。
	Step = "leftovers"
	// PostcheckStep は、削除の後の照合が同じ作業ディレクトリの results/ へ書く結果の名前。掃除の driver の verdict が読む。
	PostcheckStep = "postcheck"
	// TTL は、読む側が受ける作業ファイルの古さの上限。同じ job の中の前の目的が書いたものだけを読む。
	TTL = time.Hour
	// resultsDir は、目的ごとの終了コードを置く、作業ディレクトリからの相対の名前。
	resultsDir = "results"
)

var (
	regionPattern = regexp.MustCompile(`^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]$`)
	bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	rolePattern   = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
	aliasPattern  = regexp.MustCompile(`^alias/[A-Za-z0-9/_-]{1,250}$`)
	keyIDPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// tagKeyPattern は Tags の tag の key の形。usecasePattern・prefixPattern は宣言の usecase・name_prefix と同じ字面。
	tagKeyPattern  = regexp.MustCompile(`^[a-z]+:[a-z]+$`)
	usecasePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	prefixPattern  = regexp.MustCompile(`^[a-z]{2,8}$`)

	// idPatterns は、種類ごとの、消してよい識別子の形。
	idPatterns = map[string]*regexp.Regexp{"s3-bucket": bucketPattern, "kms-key": keyIDPattern, "kms-alias": aliasPattern, "iam-role": rolePattern}

	// ErrShape は、作業ファイルが読めないか、形が崩れていることを表します。
	ErrShape = xerrors.New("❌ 余剰の作業ファイルの形が違います")
	// ErrNotDone は、照合の結果が無いか、作業ファイルを書き終えた値（0 か 1）でないことを表します。
	ErrNotDone = xerrors.New("❌ 照合が余剰の作業ファイルを書き終えていません")
	// ErrStale は、照合が余剰を分けた時刻が TTL より古いか、先の時刻であることを表します。
	ErrStale = xerrors.New("❌ 余剰の作業ファイルがこの job のものでない（古いか、時刻が先）")
)

// Tags は、照合が鍵の所有の根拠にした tag の key と値の形です。照合が期待残存の宣言から写し、掃除の driver が鍵の削除の
// 予約の直前に、鍵の tag を読み直して照らす。run の tag の値は `<RunPrefix>` に [0-9a-z] を2文字から
// （RunMaxLength - len(RunPrefix)）文字まで続けた形、usecase の tag の値は Usecase と同じ。
type Tags struct {
	RunKey       string `json:"run_key"`
	RunPrefix    string `json:"run_prefix"`
	RunMaxLength int    `json:"run_max_length"`
	UsecaseKey   string `json:"usecase_key"`
	Usecase      string `json:"usecase"`
}

// RunMatches は、v が run の tag の値の形に当たるかを返します。
func (t Tags) RunMatches(v string) bool {
	rest, ok := strings.CutPrefix(v, t.RunPrefix)
	if !ok || len(rest) < 2 || len(v) > t.RunMaxLength {
		return false
	}

	return strings.Trim(rest, "0123456789abcdefghijklmnopqrstuvwxyz") == ""
}

func (t Tags) invalid() bool {
	return !tagKeyPattern.MatchString(t.RunKey) || !tagKeyPattern.MatchString(t.UsecaseKey) || t.RunKey == t.UsecaseKey ||
		!prefixPattern.MatchString(t.RunPrefix) || t.RunMaxLength < len(t.RunPrefix)+2 || t.RunMaxLength > 64 ||
		!usecasePattern.MatchString(t.Usecase)
}

// Set は、1つの region の、所有の根拠を確かめた消してよい余剰の識別子と、消さない余剰の資源の種類ごとの件数と、照合が
// それを分けた時刻（UTC）と、鍵の所有の根拠の tag です。各欄は空でもよいが、欠けてはならない（欠けた欄を「余剰が無い」と
// 読まない）。時刻は Read が古さの確認に読む。
type Set struct {
	GeneratedAt time.Time `json:"generated_at"`
	Region      string    `json:"region"`
	// Kinds は、照合が列挙した種類と、その消し方（期待残存の宣言の写し）。
	Kinds map[string]string `json:"kinds"`
	// Deletable は、種類ごとの消してよい識別子。key の集合は、Kinds のうち消し方が none でない種類とちょうど同じ ——
	// 欠けた種類を「余剰が無い」と読まず、消さない種類が消す側に混ざらない。
	Deletable map[string][]string `json:"deletable"`
	// AliasTargets は、消してよい alias の名前ごとの、参照先の鍵の ID（所有の根拠を確かめた後のもの）。key の集合は
	// Deletable の kms-alias と同じ。
	AliasTargets map[string]string `json:"alias_targets"`
	Undeletable  map[string]int    `json:"undeletable"`
	Tags         Tags              `json:"tags"`
}

// IDs は、kind の種類の消してよい識別子を返します。照合が消す側に入れなかった種類（宣言に無いか、消し方が none）は nil。
func (s Set) IDs(kind string) []string {
	return s.Deletable[kind]
}

// Marshal は、s の形を確かめてから JSON に組みます。形が崩れていれば ErrShape を返す。
func Marshal(s Set) ([]byte, error) {
	if reason := s.invalid(); reason != "" {
		return nil, xerrors.Wrap(ErrShape, reason)
	}

	raw, err := json.Marshal(s)
	if err != nil {
		return nil, xerrors.Wrap(ErrShape, "JSON に組めません")
	}

	return raw, nil
}

// Parse は、raw を読みます。知らない欄、2つ目の値、欠けた欄、形の崩れた識別子を ErrShape にする。
func Parse(raw []byte) (Set, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var s Set
	if err := dec.Decode(&s); err != nil {
		return Set{}, xerrors.Wrap(ErrShape, "JSON を読めません")
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Set{}, xerrors.Wrap(ErrShape, "値が2つ以上あります")
	}

	if reason := s.invalid(); reason != "" {
		return Set{}, xerrors.Wrap(ErrShape, reason)
	}

	return s, nil
}

// Read は、照合が work の results/ へ書いた結果が 0 か 1 であることを確かめてから、work の作業ファイルを読み、余剰と
// 読んだバイト列を返します。結果が無いか 0・1 でなければ ErrNotDone、ファイルが無いか読めないか形が崩れていれば
// ErrShape、分けた時刻が now から TTL より古いか now より先なら ErrStale にする —— 照合が前の作業ファイルを消す前に
// 落ちた起動のあとに、前の起動のファイルを読まない。
func Read(readFile func(string) ([]byte, error), work string, now time.Time) (Set, []byte, error) {
	result, err := readFile(filepath.Join(work, resultsDir, Step))
	if err != nil {
		return Set{}, nil, xerrors.Wrap(ErrNotDone, "照合の結果を読めません")
	}

	if v := strings.TrimSpace(string(result)); v != "0" && v != "1" {
		return Set{}, nil, xerrors.Wrap(ErrNotDone, "照合の結果が 0 か 1 でない")
	}

	raw, err := readFile(filepath.Join(work, File))
	if err != nil {
		return Set{}, nil, xerrors.Wrap(ErrShape, "余剰の作業ファイルを読めません")
	}

	s, err := Parse(raw)
	if err != nil {
		return Set{}, nil, err
	}

	if age := now.Sub(s.GeneratedAt); age < 0 || age > TTL {
		return Set{}, nil, ErrStale
	}

	return s, raw, nil
}

// Count は、消してよい識別子の件数です。
func (s Set) Count() int {
	n := 0
	for _, ids := range s.Deletable {
		n += len(ids)
	}

	return n
}

// invalid は、s が形に当たらない理由を返します。理由は欄の名前だけで、ファイルの値を含めない（呼び出し側の error は
// 公開の面へ出る）。
func (s Set) invalid() string {
	switch {
	case s.GeneratedAt.IsZero() || s.GeneratedAt.Location() != time.UTC:
		return "generated_at"
	case !regionPattern.MatchString(s.Region):
		return "region"
	case s.Kinds == nil || s.Deletable == nil || s.AliasTargets == nil || s.Undeletable == nil:
		return "欠けた欄があります"
	case len(s.Kinds) == 0:
		return "kinds"
	case s.Tags.invalid():
		return "tags"
	}

	deleted := 0

	// 理由が map の順で変わらないように、名前の順で見る。
	for _, name := range slices.Sorted(maps.Keys(s.Kinds)) {
		how := s.Kinds[name]

		k, ok := replica.LookupKind(name)
		if !ok || !slices.Contains(k.Deletes, how) {
			return "kinds"
		}

		ids, listed := s.Deletable[name]

		switch {
		case how == replica.DeleteNone && listed:
			return "deletable（消さない種類が在ります）"
		case how == replica.DeleteNone:
			continue
		case ids == nil:
			return "deletable（欠けた種類が在ります）"
		case !all(ids, idPatterns[name]):
			return "deletable の " + name
		}

		deleted++
	}

	if deleted != len(s.Deletable) {
		return "deletable（宣言に無い種類が在ります）"
	}

	if len(s.AliasTargets) != len(s.Deletable["kms-alias"]) {
		return "alias_targets"
	}

	for _, name := range s.Deletable["kms-alias"] {
		if !keyIDPattern.MatchString(s.AliasTargets[name]) {
			return "alias_targets"
		}
	}

	for k, n := range s.Undeletable {
		if _, declared := s.Kinds[k]; !declared || n < 1 {
			return "undeletable"
		}
	}

	return ""
}

// all は、values が重ならず、すべて pattern に当たることを返します。
func all(values []string, pattern *regexp.Regexp) bool {
	if duplicated(values) {
		return false
	}

	for _, v := range values {
		if !pattern.MatchString(v) {
			return false
		}
	}

	return true
}

func duplicated(values []string) bool {
	sorted := slices.Sorted(slices.Values(values))

	return len(slices.Compact(sorted)) != len(values)
}
