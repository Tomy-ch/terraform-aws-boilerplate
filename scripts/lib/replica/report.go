package replica

import (
	"fmt"
	"io"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ErrNG は、確かめの結果が期待と合わないこと（終了コード 1）を表します。
var ErrNG = xerrors.New("❌ 期待と合わない結果があります")

// Report は、確認の行を出し、NG の有無と、確かめ（OK か Fail）を出した数を覚えます。出す行は公開の面（run のログ）へ出るので、
// 固定の文と、許可の文法（scripts/lib/publicdiag）の行だけにする（ADR-0602 決定13）。
type Report struct {
	out    io.Writer
	ng     bool
	checks int
}

// NewReport は、out へ行を出す Report を返します。
func NewReport(out io.Writer) *Report {
	return &Report{out: out}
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

// Line は、text が空でなければ text の行を出し、fields があれば診断の行を続けます。
func (r *Report) Line(text string, fields []publicdiag.Field) {
	if text != "" {
		fmt.Fprintln(r.out, text)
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

// Result は、Fail を出していれば ErrNG を返します。
func (r *Report) Result() error {
	if r.ng {
		return ErrNG
	}

	return nil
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

// Absorb は、別の Report が溜めた行 lines を自分の出力へ写し、その NG と確かめの数を引き継ぎます。
func (r *Report) Absorb(other *Report, lines io.Reader) error {
	if _, err := io.Copy(r.out, lines); err != nil {
		return xerrors.Wrap(ErrPrecondition, "出力を書けません")
	}

	r.ng = r.ng || other.ng
	r.checks += other.checks

	return nil
}
