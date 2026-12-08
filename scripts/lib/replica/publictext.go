package replica

import (
	"regexp"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// Withheld は、公開できない形を含む行の代わりに出す固定の文。
const Withheld = "⚠️ 公開できない形を含む行を伏せました"

// ErrUnpublishable は、公開できない形を含む行を伏せたので、段を判定できないこと（終了コード 2）を表します。
var ErrUnpublishable = xerrors.New("❌ 公開できない形を含む行が在るので、判定できません")

// unpublishable は、公開の面（run のログ）へ出す自由な文に在ってはならない形。ARN の頭（大文字小文字を問わず、`arn:` に
// partition の語と `:` が続く。`_arn` で終わる output の名前に区切りの `: ` が続く文は当てない）、URL、アカウントの ID に当たる
// 12 桁以上の数字の並び、種類の表が ID の形を持つ種類の ID、鍵の ID。この run の project は、値を受ける Unpublishable が見る。
var unpublishable = func() []*regexp.Regexp {
	forms := []string{`(?i)arn:[a-z0-9-]+:`, `://`, `[0-9]{12}`, unanchored(KeyIDPattern)}

	for _, k := range kinds {
		if p := k.IDPattern(); p != nil {
			forms = append(forms, unanchored(p))
		}
	}

	out := make([]*regexp.Regexp, 0, len(forms))
	for _, f := range forms {
		out = append(out, regexp.MustCompile(f))
	}

	return out
}()

// unanchored は、全体に当てる形 p から頭の ^ と末尾の $ を外した、文の中で探す形を返します。
func unanchored(p *regexp.Regexp) string {
	return strings.TrimSuffix(strings.TrimPrefix(p.String(), "^"), "$")
}

// Unpublishable は、text が、公開の面へ出してはならない形（unpublishable）か、空でない run（この run の project）の字面を
// 含むかを返します。形の検査であり、どの形にも当たらない秘密（署名の文字列だけ、など）は true にしない。
func Unpublishable(text, run string) bool {
	if run != "" && strings.Contains(text, run) {
		return true
	}

	for _, p := range unpublishable {
		if p.MatchString(text) {
			return true
		}
	}

	return false
}

// PublicLine は、公開の面へ出す行と、text をそのまま出せるかを返します。text が Unpublishable なら、Withheld と false を返す。
func PublicLine(text, run string) (string, bool) {
	if Unpublishable(text, run) {
		return Withheld, false
	}

	return text, true
}
