package regotest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// Entry は `opa test -f json` の1要素です。duration はナノ秒です。
type Entry struct {
	Package  string          `json:"package"`
	Name     string          `json:"name"`
	Fail     bool            `json:"fail"`
	Error    json.RawMessage `json:"error"`
	Skip     bool            `json:"skip"`
	Duration int64           `json:"duration"`
}

// failure は、落ちたケースなら名前と理由を返します。時間切れは error（eval_cancel_error）として表れます。
func (e Entry) failure() (string, bool) {
	name := e.CaseName()
	if len(e.Error) > 0 && string(e.Error) != "null" {
		var te struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &te) == nil && te.Code != "" {
			return fmt.Sprintf("%s: %s: %s", name, te.Code, te.Message), true
		}

		return fmt.Sprintf("%s: %s", name, e.Error), true
	}
	if e.Fail {
		return name, true
	}

	return "", false
}

// ParseVerify は、`opa test -f json` の出力を読みます。配列でない出力（opa が起動できなかった、コンパイルの誤りで何も
// 書かなかった）と、package と name を持たない要素は ErrRead です。
func ParseVerify(report []byte) ([]Entry, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(report), []byte("[")) {
		return nil, xerrors.Wrap(ErrRead, "opa test の結果を解釈できません: JSON の配列ではありません")
	}
	var entries []Entry
	if err := json.Unmarshal(report, &entries); err != nil {
		return nil, xerrors.Wrapf(ErrRead, "opa test の結果を解釈できません: %v", err)
	}
	// null や {} の要素はゼロ値になり、通った1件に数えられてしまう。opa test の要素は package と name を必ず持つ。
	for i, e := range entries {
		if e.Package == "" || e.Name == "" {
			return nil, xerrors.Wrapf(ErrRead, "opa test の結果の %d 番目の要素が package と name を持ちません", i+1)
		}
	}

	return entries, nil
}

// CountTests は、テストの rego の行頭の `test_` を数えます。opa test が走らせたテストの数と独立に得る宣言の側です。
func CountTests(files []File) int {
	n := 0
	for _, f := range files {
		if !f.Test {
			continue
		}
		for line := range strings.SplitSeq(f.Src, "\n") {
			if strings.HasPrefix(line, "test_") {
				n++
			}
		}
	}

	return n
}

// JudgeVerify は、opa test の結果を、宣言のテストの数 want と突き合わせます。落ちたテストが1つでもあるか、通った
// 数が want でなければ失敗します。skip したケースは通った数に入れません。
func JudgeVerify(report []byte, want int) (int, []string, error) {
	entries, err := ParseVerify(report)
	if err != nil {
		return 0, nil, err
	}

	return JudgeEntries(entries, want)
}

// JudgeEntries は、読んだ要素を宣言のテストの数 want と突き合わせます（判定は JudgeVerify と同じ）。
func JudgeEntries(entries []Entry, want int) (int, []string, error) {
	passed := 0
	var failed []string
	for _, e := range entries {
		if f, ok := e.failure(); ok {
			failed = append(failed, f)

			continue
		}
		if !e.Skip {
			passed++
		}
	}
	if len(failed) > 0 {
		return passed, failed, xerrors.Wrapf(ErrFailed, "Rego のテストが落ちました（%d 件）", len(failed))
	}
	if passed != want {
		return passed, nil, xerrors.Wrapf(ErrFailed, "通った Rego のテストが %d 件で、宣言された %d 件と一致しません", passed, want)
	}

	return passed, nil, nil
}

// Slowest は、時間のかかったケースを長い順に n 件返します。上限との余裕を読むための表示で、判定には使いません。
func Slowest(entries []Entry, n int) []string {
	entries = byDuration(entries)
	out := make([]string, 0, min(n, len(entries)))
	for _, e := range entries[:min(n, len(entries))] {
		out = append(out, e.CaseName()+" "+e.Elapsed().String())
	}

	return out
}

// Over は、所要が limit を超えた（limit ちょうどは含めない）ケースを、長い順にすべて返します。
func Over(entries []Entry, limit time.Duration) []Entry {
	var out []Entry
	for _, e := range byDuration(entries) {
		if time.Duration(e.Duration) > limit {
			out = append(out, e)
		}
	}

	return out
}

// Unmeasured は、通ったケースのうち、所要が0以下（報告に duration が無いか null を含む）のものの名前を返します。
// 所要を読めないケースを余裕の集計に入れると、超えたケースを0件と数えてしまう。
func Unmeasured(entries []Entry) []string {
	var out []string
	for _, e := range entries {
		if _, failed := e.failure(); !failed && !e.Skip && e.Duration <= 0 {
			out = append(out, e.CaseName())
		}
	}

	return out
}

// CaseName は、data. を除いた package とテストの名前を . でつないだ、ケースの完全な名前です。
func (e Entry) CaseName() string { return strings.TrimPrefix(e.Package, "data.") + "." + e.Name }

// Elapsed は、所要をミリ秒に丸めた値です。
func (e Entry) Elapsed() time.Duration { return time.Duration(e.Duration).Round(time.Millisecond) }

func byDuration(entries []Entry) []Entry {
	entries = slices.Clone(entries)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Duration > entries[j].Duration })

	return entries
}
