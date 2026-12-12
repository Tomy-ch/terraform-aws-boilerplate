package regotest

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// TestID は、Rego のテストの完全な名前です。Pkg は `data.` を除いた package です。
type TestID struct {
	Pkg  string
	Name string
}

func (id TestID) String() string { return id.Pkg + "." + id.Name }

func compareTestID(a, b TestID) int {
	return cmp.Or(strings.Compare(a.Pkg, b.Pkg), strings.Compare(a.Name, b.Name))
}

var (
	testName = regexp.MustCompile(`^test_[A-Za-z0-9_]*`)
	// packageLine は、package の宣言です。字下げと区切りの空白はタブでもよく、行末のコメント（#）は名前に含めない。opa が報告する
	// package の名前と突き合わせる。
	packageLine = regexp.MustCompile(`^[ \t]*package[ \t]+([^\s#]+)`)
)

// DeclaredTests は、テストの rego の package の行と、CountTests と同じ行頭の `test_` から、宣言されたテストを
// package と名前の順に並べて返します。package の行が無いファイルと、同じテストの2回の宣言は ErrRead です。
func DeclaredTests(files []File) ([]TestID, error) {
	var ids []TestID
	for _, f := range files {
		if !f.Test {
			continue
		}
		pkg := ""
		for line := range strings.SplitSeq(f.Src, "\n") {
			if m := packageLine.FindStringSubmatch(line); m != nil && pkg == "" {
				pkg = m[1]

				continue
			}
			if name := testName.FindString(line); name != "" {
				if pkg == "" {
					return nil, xerrors.Wrapf(ErrRead, "%s: package の行より前にテストがあります", f.Rel)
				}
				ids = append(ids, TestID{Pkg: pkg, Name: name})
			}
		}
	}
	slices.SortFunc(ids, compareTestID)
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			return nil, xerrors.Wrapf(ErrRead, "テスト %s が2回宣言されています", ids[i])
		}
	}

	return ids, nil
}

// identChars は、Rego の識別子に使える文字です。テストの名前の最後の1文字は、必ずこのどれかになる。
const identChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"

// ShardClasses は、テストの名前の最後の1文字で shard を分けるときの、shard ごとの文字の集合を返します。宣言の中で
// 多い文字から順に、件数の少ない shard へ割り当て、宣言に現れない文字は1本目に置く。どの文字もどれか1つの shard に
// 入るので、宣言の数え方が見落としたテストも、OPA が認識すればどれかの shard で走り、集める側で割り当てに無いものとして
// 落ちる。宣言の一覧で選ぶと、その一覧に無いテストはどの shard でも走らない。重さの表は持たない。
func ShardClasses(ids []TestID, n int) []string {
	count := map[byte]int{}
	for _, id := range ids {
		count[id.Name[len(id.Name)-1]]++
	}
	chars := []byte(identChars)
	slices.SortStableFunc(chars, func(a, b byte) int { return count[b] - count[a] })
	load := make([]int, n)
	classes := make([][]byte, n)
	for _, c := range chars {
		k := 0
		if count[c] > 0 {
			k = slices.Index(load, slices.Min(load))
		}
		load[k] += count[c]
		classes[k] = append(classes[k], c)
	}
	out := make([]string, n)
	for k, c := range classes {
		slices.Sort(c)
		out[k] = string(c)
	}

	return out
}

// AssignShards は、宣言のテストを、名前の最後の1文字が属する shard へ割り当てます。
func AssignShards(ids []TestID, n int) [][]TestID {
	classes := ShardClasses(ids, n)
	shards := make([][]TestID, n)
	for _, id := range ids {
		last := id.Name[len(id.Name)-1]
		k := slices.IndexFunc(classes, func(c string) bool { return strings.IndexByte(c, last) >= 0 })
		shards[k] = append(shards[k], id)
	}

	return shards
}

// ShardRegex は、名前の最後の1文字が class に入るテストに一致する、opa test --run の選択式を返します。opa は
// `data.<package>.<name>` と照合する。class は識別子の文字だけなので、括弧の中で逃がす文字は無い。
func ShardRegex(class string) string {
	return `^data\..*[` + class + `]$`
}

// ParseShard は、`<index>/<total>` を読みます。
func ParseShard(s string) (int, int, error) {
	a, b, ok := strings.Cut(s, "/")
	k, errK := strconv.Atoi(a)
	n, errN := strconv.Atoi(b)
	if !ok || errK != nil || errN != nil || n < 1 || k < 1 || k > n {
		return 0, 0, xerrors.Wrapf(ErrUsage, "-shard は <番号>/<本数>（1 <= 番号 <= 本数）です: %q", s)
	}

	return k, n, nil
}

// ReportName は、shard k/n の報告のファイルの名前です。
func ReportName(k, n int) string { return fmt.Sprintf("verify-%d-of-%d.json", k, n) }

// ReadShardReports は、dir の下の shard ごとの報告を読み、合わせた要素と、宣言のうちその報告が受け持つテストの数を
// 返します。only が 0 なら、本数 total の報告（verify-<番号>-of-<total>.json）が 1 から total までちょうど1つずつ
// あることを求めます。only が k なら、shard k/total の報告だけがあることを求めます（shard の job が自分の報告を確かめる）。
// 本数は報告の名前から読まず、呼び出し側が渡す。全件を入れた1本の報告が、2本に割ったつもりの集約を通さないため。
// 各報告は0件であってはならず、報告したテストの集合が、宣言 ids をその本数で割り当てたときのその shard の集合と
// 一致しなければなりません。同じテストが2回報告されても落とします。件数だけの突き合わせでは、欠けた1件と余分な1件が
// 打ち消し合って通るため、名前で突き合わせる。
func ReadShardReports(dir string, ids []TestID, total, only int, w io.Writer) ([]Entry, int, error) {
	if total < 1 || total > len(ids) || only < 0 || only > total {
		return nil, 0, xerrors.Wrapf(ErrUsage, "shard の本数 %d（宣言 %d 件）と番号 %d が合いません", total, len(ids), only)
	}
	shards := []int{only}
	if only == 0 {
		shards = shards[:0]
		for k := 1; k <= total; k++ {
			shards = append(shards, k)
		}
	}
	var want []string
	for _, k := range shards {
		want = append(want, ReportName(k, total))
	}
	dirents, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil, 0, xerrors.Wrapf(ErrRead, "%s: %v", dir, err)
	}
	var got []string
	for _, e := range dirents {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		if len(got) == 0 {
			return nil, 0, xerrors.Wrapf(ErrNoInput, "%s: shard の報告がありません", dir)
		}

		return nil, 0, xerrors.Wrapf(ErrRead, "%s: shard の報告は %s が要ります（あったもの: %s）", dir, strings.Join(want, "・"), strings.Join(got, "・"))
	}
	assigned := AssignShards(ids, total)
	for _, k := range shards {
		if len(assigned[k-1]) == 0 {
			return nil, 0, xerrors.Wrapf(ErrNoInput, "shard %d/%d に割り当てた Rego のテストがありません（宣言 %d 件）", k, total, len(ids))
		}
	}
	seen := map[TestID]int{}
	var all []Entry
	declared := 0
	for _, k := range shards {
		path := filepath.Join(dir, ReportName(k, total))
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, 0, xerrors.Wrapf(ErrRead, "%s: %v", path, err)
		}
		entries, err := ParseVerify(raw)
		if err != nil {
			return nil, 0, xerrors.Wrapf(err, "shard %d/%d", k, total)
		}
		if len(entries) == 0 {
			return nil, 0, xerrors.Wrapf(ErrNoInput, "shard %d/%d が Rego のテストを1件も報告していません", k, total)
		}
		got := make([]TestID, 0, len(entries))
		for _, e := range entries {
			id := TestID{Pkg: strings.TrimPrefix(e.Package, "data."), Name: e.Name}
			if prev, dup := seen[id]; dup {
				return nil, 0, xerrors.Wrapf(ErrFailed, "テスト %s が shard %d と %d の両方で報告されました", id, prev, k)
			}
			seen[id] = k
			// todo_ の名前の skip は宣言に数えないので、割り当てと比べない。通った数にも入らない（JudgeEntries）。ほかの skip は
			// 比べて、割り当てに無いものとして落とす。
			if !e.Skip || !strings.HasPrefix(e.Name, "todo_") {
				got = append(got, id)
			}
		}
		slices.SortFunc(got, compareTestID)
		if missing, extra := diffTestIDs(assigned[k-1], got); len(missing)+len(extra) > 0 {
			for _, id := range missing {
				fmt.Fprintf(w, "  shard %d/%d が報告していない: %s\n", k, total, id)
			}
			for _, id := range extra {
				fmt.Fprintf(w, "  shard %d/%d に割り当てていない: %s\n", k, total, id)
			}

			return nil, 0, xerrors.Wrapf(ErrFailed, "shard %d/%d の報告が割り当てと一致しません（欠け %d 件、余分 %d 件）", k, total, len(missing), len(extra))
		}
		all = append(all, entries...)
		declared += len(assigned[k-1])
	}
	if only == 0 {
		fmt.Fprintf(w, "✅ shard %d 本の報告が、割り当てと名前で一致しました\n", total)
	} else {
		fmt.Fprintf(w, "✅ shard %d/%d の報告が、割り当てと名前で一致しました\n", only, total)
	}

	return all, declared, nil
}

// diffTestIDs は、並べた want と got を突き合わせ、want にだけあるものと got にだけあるものを返します。
func diffTestIDs(want, got []TestID) ([]TestID, []TestID) {
	var missing, extra []TestID
	i, j := 0, 0
	for i < len(want) || j < len(got) {
		switch {
		case j == len(got) || (i < len(want) && compareTestID(want[i], got[j]) < 0):
			missing = append(missing, want[i])
			i++
		case i == len(want) || compareTestID(want[i], got[j]) > 0:
			extra = append(extra, got[j])
			j++
		default:
			i++
			j++
		}
	}

	return missing, extra
}
