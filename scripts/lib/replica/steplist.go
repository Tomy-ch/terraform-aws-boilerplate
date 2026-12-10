package replica

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ListCommand は、検証の中身の binary が、段の登録を JSON で出す目的の名前。段の名前には使えない。
const ListCommand = "steps"

// ErrSteps は、検証の中身の binary が出した段の登録を読めないか、形に当たらないことを表します。
var ErrSteps = xerrors.New("❌ 検証の中身の段の登録を読めません")

// StepSpec は、1つの段の登録のうち、段を起動する入口が引数を組むのに要るもの。Flags は Step.Flags、Fixture は Step.Fixture。
type StepSpec struct {
	Name string `json:"name"`
	// When は、Step.When。apply と destroy の間の段（WhenProbe）は欄を書かない。
	When    string   `json:"when,omitempty"`
	Flags   []string `json:"flags"`
	Fixture string   `json:"fixture,omitempty"`
}

type stepList struct {
	Steps []StepSpec `json:"steps"`
}

// reservedStep は、name が、検証の中身の段の名前に使えない名前（driver の段と ListCommand）かを返します。
func reservedStep(name string) bool {
	return slices.Contains(commonSteps, name) || name == ListCommand
}

// invalid は、段の登録 s が形に当たらない理由を返します。当たれば空文字を返す。段の名前は宣言の probes と同じ形で、予約した
// 名前と重ならず、Flags は stepFlags の名前だけを重なりなく持ち、Fixture は Flags が fixture を持つときだけ、段の名前と同じ形で持つ。
func (s StepSpec) invalid() string {
	switch {
	case !probePattern.MatchString(s.Name) || reservedStep(s.Name):
		return "段の名前が形の外か、予約した名前"
	case !slices.Contains([]string{WhenPre, WhenProbe, WhenPost}, s.When):
		return s.Name + " の when が、pre・post・空の外"
	case duplicated(s.Flags) || slices.ContainsFunc(s.Flags, func(f string) bool { return !slices.Contains(stepFlags, f) }):
		return s.Name + " の flags が、region・resident・fixture の外か重なる"
	case slices.Contains(s.Flags, "fixture") != (s.Fixture != ""):
		return s.Name + " の fixture は、flags が fixture を持つときだけ書く"
	case s.Fixture != "" && !probePattern.MatchString(s.Fixture):
		return s.Name + " の fixture が directory の名前の形の外"
	}

	return ""
}

// specs は、段の登録を、名前の順の StepSpec にして返します。
func specs(steps map[string]Step) []StepSpec {
	out := make([]StepSpec, 0, len(steps))

	for _, name := range slices.Sorted(maps.Keys(steps)) {
		s := steps[name]
		out = append(out, StepSpec{Name: name, When: s.When, Flags: slices.Clone(s.Flags), Fixture: s.Fixture})
	}

	return out
}

// listSteps は、ListCommand の目的。段の登録が形に当たり、引数が無ければ、登録を JSON で w へ書いて 0 を返す。そうでなければ
// 何も書かずに 2 を返す（結果の file も書かない。段ではない）。
func listSteps(tool string, steps map[string]Step, rest []string, w io.Writer) int {
	if len(rest) > 0 || !registered(steps) {
		_, _ = io.WriteString(w, xerrors.Wrap(ErrUsage, tool+" "+ListCommand+" は引数を取らず、段の登録が形に当たるときだけ出す").Error()+"\n")

		return 2
	}

	raw, err := json.Marshal(stepList{Steps: specs(steps)})
	if err != nil {
		return 2
	}

	if _, err := w.Write(append(raw, '\n')); err != nil {
		return 2
	}

	return 0
}

// explicitProbeWhen は、段の登録の JSON raw のどれかの段が、when の欄を、pre と post のほかの値（null と空文字を含む）で
// 書くかを返します。構造体への読み取りは、欄の省略と null と空文字を同じに読む。読めなければ false（ParseSteps が拒む）。
func explicitProbeWhen(raw []byte) bool {
	var l struct {
		Steps []map[string]json.RawMessage `json:"steps"`
	}
	if json.Unmarshal(raw, &l) != nil {
		return false
	}

	for _, s := range l.Steps {
		for k, v := range s {
			var when *string
			if strings.EqualFold(k, "when") && (json.Unmarshal(v, &when) != nil || when == nil || (*when != WhenPre && *when != WhenPost)) {
				return true
			}
		}
	}

	return false
}

// ParseSteps は、ListCommand の出力 raw を読み、段の登録を出力の順で返します。知らない欄、JSON の後ろの続き、同じ object の
// 同じ鍵、段の0件、名前の重なり、形に当たらない段（StepSpec.invalid）は ErrSteps にする。
func ParseSteps(raw []byte) ([]StepSpec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var l stepList
	if err := dec.Decode(&l); err != nil {
		return nil, xerrors.Wrap(ErrSteps, "JSON として読めない")
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, xerrors.Wrap(ErrSteps, "JSON の後ろに続きが在る")
	}

	// encoding/json は鍵を大文字小文字を区別せずに欄へ当てるので、畳んで比べる。
	if DuplicateKey(raw) {
		return nil, xerrors.Wrap(ErrSteps, "同じ object に、大文字小文字を除いて同じ鍵が2つ在る")
	}

	if len(l.Steps) == 0 {
		return nil, xerrors.Wrap(ErrSteps, "段が1つも無い")
	}

	if explicitProbeWhen(raw) {
		return nil, xerrors.Wrap(ErrSteps, "when は pre か post だけを書く（apply と destroy の間の段は欄を書かない）")
	}

	names := make([]string, 0, len(l.Steps))

	for _, s := range l.Steps {
		if reason := s.invalid(); reason != "" {
			return nil, xerrors.Wrap(ErrSteps, reason)
		}

		names = append(names, s.Name)
	}

	if duplicated(names) {
		return nil, xerrors.Wrap(ErrSteps, "段の名前が重なる")
	}

	return l.Steps, nil
}
