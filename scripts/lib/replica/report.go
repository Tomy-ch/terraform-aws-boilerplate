package replica

import (
	"fmt"
	"io"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ErrNG は、確かめの結果が期待と合わないこと（終了コード 1）を表します。
var ErrNG = xerrors.New("❌ 期待と合わない結果があります")

// Report は、確認の行を出し、NG の有無と、確かめ（OK か Fail）を出した数を覚えます。出す行は公開の面（run のログ）へ出るので、
// 固定の文と、許可の文法（scripts/lib/publicdiag）の行だけにする（ADR-0602 決定13）。
//
// OK・Fail・Note・Line に渡す文は、公開の面にそのまま出る。固定の文だけにし、応答の本文・URL・ID・ARN・外から来た文字列を
// 入れない。出す前に形の検査（Unpublishable）に通し、当たった行は Withheld に置き換えて、その行の診断の欄も出さず、Result を
// ErrUnpublishable にする。保証しないこと: どの形にも当たらない秘密（署名の文字列だけ、など）は通る。
type Report struct {
	out      io.Writer
	run      string
	ng       bool
	withheld bool
	checks   int
}

// NewReport は、out へ行を出す Report を返します。
func NewReport(out io.Writer) *Report {
	return &Report{out: out}
}

// Guard は、この run の project の字面を含む文も、出さない形に足し、r を返します。空の run は何も足さない。
func (r *Report) Guard(run string) *Report {
	r.run = run

	return r
}

// OK は、確かめた事項の固定の文を ✅ の行で出し、fields があれば診断の行を続けます。
func (r *Report) OK(text string, fields ...publicdiag.Field) {
	r.checks++
	r.Line("✅ "+text, fields)
}

// Fail は、合わない事項の固定の文を ❌ の行で出し、fields があれば診断の行を続けます。
func (r *Report) Fail(text string, fields ...publicdiag.Field) {
	r.ng = true
	r.checks++
	r.Line("❌ "+text, fields)
}

// Note は、判定でない事項（前提が無いので省いたこと）の固定の文を ⚠️ の行で出します。
func (r *Report) Note(text string) {
	r.Line("⚠️ "+text, nil)
}

// Line は、text が空でなければ text の行を出し、fields があれば診断の行を続けます。text が Unpublishable なら、Withheld の
// 行だけを出す。
func (r *Report) Line(text string, fields []publicdiag.Field) {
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

// Checks は、出した確かめ（OK と Fail）の数を返します。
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
// 自分の形の検査（Guard の run を含む）に通し、当たった行は Withheld に置き換える。診断の行（publicdiag.Prefix で始まる行）は
// 検査しない。
func (r *Report) Absorb(other *Report, lines io.Reader) error {
	raw, err := io.ReadAll(lines)
	if err != nil {
		return xerrors.Wrap(ErrPrecondition, "溜めた行を読めません")
	}

	for line := range strings.Lines(string(raw)) {
		// 診断の行は、接頭辞ではなく許可の文法（publicdiag.Valid）で見分ける。接頭辞を名乗るだけの自由な文は、ほかの行と同じ検査に通す。
		if bare := strings.TrimSuffix(line, "\n"); !publicdiag.Valid(bare) {
			text, ok := PublicLine(bare, r.run)
			if !ok {
				r.withheld = true
				line = text + "\n"
			}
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
