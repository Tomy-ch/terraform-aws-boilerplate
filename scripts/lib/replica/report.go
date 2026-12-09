package replica

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ErrNG は、確かめの結果が期待と合わないこと（終了コード 1）を表します。
var ErrNG = xerrors.New("❌ 期待と合わない結果があります")

// Report は、公開の面（run のログ）へ確認の行を出し、NG の有無と、OK と Fail の回数を覚えます。
//
// OK・Fail・Note・Line には固定の文だけを渡し、外から来た応答や識別子を入れない。診断の欄は、許可の文法（scripts/lib/publicdiag）に
// 従う（ADR-0602 決定13）。文を伏せるときは、その行の診断の欄も出さず、Result を ErrUnpublishable にする。形の検査は、どの形にも
// 当たらない秘密を伏せない（Unpublishable を見よ）。
type Report struct {
	out      io.Writer
	run      string
	ng       bool
	withheld bool
	checks   int
	scope    []publicdiag.Field
}

// NewReport は、out へ行を出す Report を返します。
func NewReport(out io.Writer) *Report {
	return &Report{out: out}
}

// Guard は、出力に含めない project の字面を run にし、r を返します。空文字は、それまでの run を外す。
func (r *Report) Guard(run string) *Report {
	r.run = run

	return r
}

// Scope は、これから出す確かめの行（OK・Fail）と、診断の欄を持つ行に添える欄を fields にします（どの置き場の確かめかを
// 名指す region）。引数なしで外す。
func (r *Report) Scope(fields ...publicdiag.Field) {
	r.scope = fields
}

// OK は、確かめた事項の固定の文を ✅ の行で出し、fields か Scope の欄があれば診断の行を続けます。
func (r *Report) OK(text string, fields ...publicdiag.Field) {
	r.checks++
	r.line("✅ "+text, r.scoped(fields))
}

// Fail は、合わない事項の固定の文を ❌ の行で出し、fields か Scope の欄があれば診断の行を続けます。
func (r *Report) Fail(text string, fields ...publicdiag.Field) {
	r.ng = true
	r.checks++
	r.line("❌ "+text, r.scoped(fields))
}

func (r *Report) scoped(fields []publicdiag.Field) []publicdiag.Field {
	return append(slices.Clone(fields), r.scope...)
}

// Note は、判定でない事項（前提が無いので省いたこと）の固定の文を ⚠️ の行で出します。
func (r *Report) Note(text string) {
	r.Line("⚠️ "+text, nil)
}

// Line は、text が空でなければ text の行を出し、fields があれば診断の行を続けます（Scope の欄を添える）。text が
// Unpublishable なら、Withheld の行だけを出す。
func (r *Report) Line(text string, fields []publicdiag.Field) {
	if len(fields) > 0 {
		fields = r.scoped(fields)
	}

	r.line(text, fields)
}

func (r *Report) line(text string, fields []publicdiag.Field) {
	if text != "" {
		line, ok := PublicLine(text, r.run)
		fmt.Fprintln(r.out, line)

		if !ok {
			r.withheld = true

			return
		}
	}

	if len(fields) == 0 {
		return
	}

	line, masked := publicdiag.Format(fields...)
	if line != "" {
		fmt.Fprintln(r.out, line)
	}

	if masked > 0 {
		fmt.Fprintf(r.out, "%smasked=%d\n", publicdiag.Prefix, masked)
	}
}

// Result は、行を伏せていれば ErrUnpublishable を、そうでなく Fail を出していれば ErrNG を返します。
func (r *Report) Result() error {
	switch {
	case r.withheld:
		return ErrUnpublishable
	case r.ng:
		return ErrNG
	}

	return nil
}

// Conclude は、段の中身が返した err と Result から、段の結果を返します。行を伏せていれば、err に依らず ErrUnpublishable
// （err が ErrNG でも 2 で終える）。そうでなければ、nil でない err、Result の順。
func (r *Report) Conclude(err error) error {
	if r.withheld || err == nil {
		return r.Result()
	}

	return err
}

// Checks は、OK と Fail を呼んだ回数を返します。伏せた確かめも数える。
func (r *Report) Checks() int {
	return r.checks
}

// ExpectDenied は、要求が reason（IdentityDeny か ResourceDeny）の policy の明示の Deny で拒まれることを確かめます。
// 別の種類の policy（SCP・boundary など）の明示の Deny は、確かめたい文が効いた証拠にならないので NG にする。
func (r *Report) ExpectDenied(aws AWSFunc, what, reason string, args ...string) error {
	_, ae, err := Try(aws, args...)

	switch {
	case err != nil:
		return err
	case ae == nil:
		r.Fail(what + "が、拒まれなかった")
	case ExplicitDeny(ae.Fields, reason):
		r.OK(what+"が、明示の Deny で拒まれた", ae.Fields...)
	case ExplicitDeny(ae.Fields, "explicit:"):
		r.Fail(what+"が、期待と違う種類の policy の明示の Deny で拒まれた", ae.Fields...)
	default:
		r.Fail(what+"が、明示の Deny でない理由で失敗した", ae.Fields...)
	}

	return nil
}

// ExpectAllowed は、対照の要求が通ることを確かめ、通れば stdout と true を返します。
func (r *Report) ExpectAllowed(aws AWSFunc, what string, args ...string) ([]byte, bool, error) {
	out, ae, err := Try(aws, args...)

	switch {
	case err != nil:
		return nil, false, err
	case ae != nil:
		r.Fail(what+"が、通らなかった（対照）", ae.Fields...)

		return nil, false, nil
	}

	r.OK(what + "が、通った（対照）")

	return out, true, nil
}

// Absorb は、別の Report が溜めた行 lines を自分の出力へ写し、その NG と、行を伏せたことと、確かめの数を引き継ぎます。写す行は、
// 診断の行も含めて1行ずつ、自分の形の検査（Guard の run を含む）に通し、当たった行は Withheld に置き換えて、行を伏せたことに
// する。lines を読めないか、出力を書けなければ ErrPrecondition。
func (r *Report) Absorb(other *Report, lines io.Reader) error {
	raw, err := io.ReadAll(lines)
	if err != nil {
		return xerrors.Wrap(ErrPrecondition, "溜めた行を読めません")
	}

	for line := range strings.Lines(string(raw)) {
		// 診断の行も同じ検査に通す。許可の文法の欄の値（operation・file ほか）は、run の字面や資源の ID の形を書ける。
		if text, ok := PublicLine(strings.TrimSuffix(line, "\n"), r.run); !ok {
			r.withheld = true
			line = text + "\n"
		}

		if _, err := io.WriteString(r.out, line); err != nil {
			return xerrors.Wrap(ErrPrecondition, "出力を書けません")
		}
	}

	r.ng = r.ng || other.ng
	r.withheld = r.withheld || other.withheld
	r.checks += other.checks

	return nil
}
