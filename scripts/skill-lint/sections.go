package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/mdscan"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// 番号付きの節の見出し。`## 3. 題` と `## §3 題` の2つの書き方を受ける。
	sectionHeading = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+(?:§([0-9]+)|([0-9]+)\.)(?:[ \t]|$)`)
	// スキル名の span の直後に続く節の参照。`` `repo-ops` §5 `` / `` `repo-ops` の §2・§3 ``。
	sectionTail = regexp.MustCompile(`^\s*(?:の\s*)?(§[0-9]+(?:\s*[・、,]\s*§[0-9]+)*)`)
	sectionNum  = regexp.MustCompile(`§([0-9]+)`)
	atxHeading  = regexp.MustCompile(`^ {0,3}(#{1,6}[ \t].*)$`)
)

// codeSpan は、行の中の inline code span 1つです。start と end は、開きと閉じのバッククォートを含む
// バイトの範囲で、text は中身の前後の空白を落としたものです。
type codeSpan struct {
	start, end int
	text       string
}

// codeSpans は、行の inline code span を位置つきで返します。
//
// 対にする規則は lib/mdscan の InlineCodes と同じ（開きと閉じの長さが同じ並び）です。位置が要るのは、
// span の前後の文字（`本書の`、`§N`）を読むためです。2つの抽出は sameSpans で突き合わせます。
func codeSpans(line string) []codeSpan {
	type run struct{ pos, n int }
	var runs []run
	for i := 0; i < len(line); {
		if line[i] != '`' {
			i++
			continue
		}
		n := 1
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		runs = append(runs, run{i, n})
		i += n
	}

	byLen := map[int][]int{}
	for k, r := range runs {
		byLen[r.n] = append(byLen[r.n], k)
	}
	next := map[int]int{}
	var out []codeSpan
	for k := 0; k < len(runs); {
		r := runs[k]
		same, j := byLen[r.n], next[r.n]
		for j < len(same) && same[j] <= k {
			j++
		}
		next[r.n] = j
		if j == len(same) {
			k++ // 閉じの無い並びはただの文字である
			continue
		}
		c := runs[same[j]]
		out = append(out, codeSpan{start: r.pos, end: c.pos + c.n, text: strings.TrimSpace(line[r.pos+r.n : c.pos])})
		k = same[j] + 1
	}
	return out
}

// sameSpans は、位置つきの抽出と lib/mdscan の抽出が同じ span を同じ順で返したかを確かめます。
func sameSpans(spans []codeSpan, texts []string) error {
	if len(spans) != len(texts) {
		return xerrors.Wrapf(errSpanMismatch, "%d 件と %d 件", len(spans), len(texts))
	}
	for i, s := range spans {
		if s.text != texts[i] {
			return xerrors.Wrapf(errSpanMismatch, "%d 件目が `%s` と `%s`", i+1, s.text, texts[i])
		}
	}
	return nil
}

// errSectionNumber は、節の参照の番号が int に収まらないことを表します。そのような番号の節は宣言できない
// ので、参照は存在しない節を指しています。
var errSectionNumber = xerrors.New("節の番号が大きすぎます")

// sectionRefs は、スキル名の span の直後の文字 rest から、節の番号を返します。続くものが節の参照で
// なければ空を返します。int に収まらない番号は返さず、errSectionNumber で返します。
func sectionRefs(rest string) ([]int, error) {
	m := sectionTail.FindStringSubmatch(rest)
	if m == nil {
		return nil, nil
	}
	var nums []int
	var errs []error
	for _, n := range sectionNum.FindAllStringSubmatch(m[1], -1) {
		v, err := strconv.Atoi(n[1])
		if err != nil {
			errs = append(errs, xerrors.Wrapf(errSectionNumber, "§%s", n[1]))
			continue
		}
		nums = append(nums, v)
	}
	return nums, xerrors.Join(errs...)
}

// collectSections は、dir の下のスキルごとに、SKILL.md が宣言する番号付きの節の番号を集めます。
//
// 番号付きの節を1つも宣言しないスキルと、SKILL.md が無いスキル（Codex の側の欠けは checkCodexLayout が
// 報告する）は持ちません。
func collectSections(root, dir string, skills map[string]bool) (map[string]map[int]bool, error) {
	sections := map[string]map[int]bool{}
	for name := range skills {
		file := dir + "/" + name + "/" + skillEntry
		content, err := os.ReadFile(filepath.Clean(filepath.Join(root, filepath.FromSlash(file))))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, xerrors.Wrapf(err, "%s の読み取り", file)
		}
		nums := map[int]bool{}
		for _, line := range mdscan.Lines(content) {
			m := sectionHeading.FindStringSubmatch(line.Text)
			if m == nil {
				continue
			}
			if v, err := strconv.Atoi(m[1] + m[2]); err == nil {
				nums[v] = true
			}
		}
		if len(nums) > 0 {
			sections[name] = nums
		}
	}
	return sections, nil
}

// headingLines は、文書のフェンスの外の ATX 見出しの行を、字下げを落として返します。
func headingLines(content []byte) []string {
	var heads []string
	for _, line := range mdscan.Lines(content) {
		if m := atxHeading.FindStringSubmatch(line.Text); m != nil {
			heads = append(heads, m[1])
		}
	}
	return heads
}

// hasHeading は、見出しの行のどれかが span と同じか、span で始まり直後が英数字でないかを返します。
//
// 前方一致にするのは、参照が見出しの題の頭だけを書く（`## Step 6` で
// `## Step 6 — Post Findings …` を指す）ことを許すためです。直後を語の境界に限るのは、`## Step 6` が
// `## Step 60` に当たって、消えた見出しの参照を通さないためです。
func hasHeading(heads []string, span string) bool {
	for _, h := range heads {
		rest, ok := strings.CutPrefix(h, span)
		if !ok {
			continue
		}
		if r, _ := utf8.DecodeRuneInString(rest); rest == "" || !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return true
		}
	}
	return false
}
