package main

import (
	"cmp"
	"flag"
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

// testID は、Rego のテストの完全な名前です。pkg は `data.` を除いた package です。
type testID struct {
	pkg  string
	name string
}

func (id testID) String() string { return id.pkg + "." + id.name }

func compareTestID(a, b testID) int {
	return cmp.Or(strings.Compare(a.pkg, b.pkg), strings.Compare(a.name, b.name))
}

var testName = regexp.MustCompile(`^test_[A-Za-z0-9_]*`)

// declaredTests は、テストの rego の package の行と、countTests と同じ行頭の `test_` から、宣言されたテストを
// package と名前の順に並べて返します。package の行が無いファイルと、同じテストの2回の宣言は errRead です。
func declaredTests(files []regoFile) ([]testID, error) {
	var ids []testID
	for _, f := range files {
		if !f.test {
			continue
		}
		pkg := ""
		for line := range strings.SplitSeq(f.src, "\n") {
			if rest, ok := strings.CutPrefix(line, "package "); ok && pkg == "" {
				pkg = strings.TrimSpace(rest)

				continue
			}
			if name := testName.FindString(line); name != "" {
				if pkg == "" {
					return nil, xerrors.Wrapf(errRead, "%s: package の行より前にテストがあります", f.rel)
				}
				ids = append(ids, testID{pkg: pkg, name: name})
			}
		}
	}
	slices.SortFunc(ids, compareTestID)
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			return nil, xerrors.Wrapf(errRead, "テスト %s が2回宣言されています", ids[i])
		}
	}

	return ids, nil
}

// identChars は、Rego の識別子に使える文字です。テストの名前の最後の1文字は、必ずこのどれかになる。
const identChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"

// shardClasses は、テストの名前の最後の1文字で shard を分けるときの、shard ごとの文字の集合を返します。宣言の中で
// 多い文字から順に、件数の少ない shard へ割り当て、宣言に現れない文字は1本目に置く。どの文字もどれか1つの shard に
// 入るので、宣言の数え方が見落としたテストも、OPA が認識すればどれかの shard で走り、集める側で割り当てに無いものとして
// 落ちる。宣言の一覧で選ぶと、その一覧に無いテストはどの shard でも走らない。重さの表は持たない。
func shardClasses(ids []testID, n int) []string {
	count := map[byte]int{}
	for _, id := range ids {
		count[id.name[len(id.name)-1]]++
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

// assignShards は、宣言のテストを、名前の最後の1文字が属する shard へ割り当てます。
func assignShards(ids []testID, n int) [][]testID {
	classes := shardClasses(ids, n)
	shards := make([][]testID, n)
	for _, id := range ids {
		last := id.name[len(id.name)-1]
		k := slices.IndexFunc(classes, func(c string) bool { return strings.IndexByte(c, last) >= 0 })
		shards[k] = append(shards[k], id)
	}

	return shards
}

// shardRegex は、名前の最後の1文字が class に入るテストに一致する、opa test --run の選択式を返します。opa は
// `data.<package>.<name>` と照合する。class は識別子の文字だけなので、括弧の中で逃がす文字は無い。
func shardRegex(class string) string {
	return `^data\..*[` + class + `]$`
}

// parseShard は、`<index>/<total>` を読みます。
func parseShard(s string) (int, int, error) {
	a, b, ok := strings.Cut(s, "/")
	k, errK := strconv.Atoi(a)
	n, errN := strconv.Atoi(b)
	if !ok || errK != nil || errN != nil || n < 1 || k < 1 || k > n {
		return 0, 0, xerrors.Wrapf(errUsage, "-shard は <番号>/<本数>（1 <= 番号 <= 本数）です: %q", s)
	}

	return k, n, nil
}

func runRegoShard(args []string, w io.Writer) error {
	fset := flag.NewFlagSet("tf-policy rego-shard", flag.ContinueOnError)
	fset.SetOutput(w)
	policy := fset.String("policy", "", "Policy の木（conftest/plan）")
	shard := fset.String("shard", "", "<番号>/<本数>")
	out := fset.String("out", "", "選択式を書くファイル")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	if *policy == "" || *shard == "" || *out == "" || fset.NArg() > 0 {
		return xerrors.Wrap(errUsage, "tf-policy rego-shard -policy <dir> -shard <番号>/<本数> -out <path>")
	}
	k, n, err := parseShard(*shard)
	if err != nil {
		return err
	}
	files, err := readPolicy(*policy)
	if err != nil {
		return err
	}
	ids, err := declaredTests(files)
	if err != nil {
		return err
	}
	if n > len(ids) {
		return xerrors.Wrapf(errNoInput, "shard の本数 %d が、宣言の Rego のテスト %d 件より多い（%s）", n, len(ids), *policy)
	}
	mine := assignShards(ids, n)[k-1]
	if len(mine) == 0 {
		return xerrors.Wrapf(errNoInput, "shard %d/%d に割り当てる Rego のテストがありません（宣言 %d 件、%s）", k, n, len(ids), *policy)
	}
	expr := shardRegex(shardClasses(ids, n)[k-1])
	if err := os.WriteFile(filepath.Clean(*out), []byte(expr), 0o600); err != nil {
		return xerrors.Wrapf(errRead, "%s: %v", *out, err)
	}
	fmt.Fprintf(w, "✅ shard %d/%d: Rego のテスト %d 件（宣言 %d 件）\n", k, n, len(mine), len(ids))

	return nil
}

var shardReport = regexp.MustCompile(`^verify-([0-9]+)-of-([0-9]+)\.json$`)

// readShardReports は、dir の下の shard ごとの報告を読み、合わせた要素を返します。報告は verify-<番号>-of-<本数>.json の
// 名前で、本数がそろい（宣言のテストの数を超えない）、番号が 1 から本数まで1つずつあることを求めます。各報告は0件であってはならず、報告したテストの
// 集合が、宣言 ids をその本数で割り当てたときのその shard の集合と一致しなければなりません。同じテストが2回報告され
// ても落とします。件数だけの突き合わせでは、欠けた1件と余分な1件が打ち消し合って通るため、名前で突き合わせる。
func readShardReports(dir string, ids []testID, w io.Writer) ([]verifyEntry, error) {
	dirents, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil, xerrors.Wrapf(errRead, "%s: %v", dir, err)
	}
	total := 0
	paths := map[int]string{}
	for _, e := range dirents {
		m := shardReport.FindStringSubmatch(e.Name())
		if e.IsDir() || m == nil {
			return nil, xerrors.Wrapf(errRead, "%s: shard の報告でないものがあります: %s", dir, e.Name())
		}
		k, errK := strconv.Atoi(m[1])
		n, errN := strconv.Atoi(m[2])
		if errK != nil || errN != nil {
			return nil, xerrors.Wrapf(errRead, "%s: shard の番号か本数を読めません: %s", dir, e.Name())
		}
		if total == 0 {
			total = n
		}
		if n != total || k < 1 || k > n || n > len(ids) {
			return nil, xerrors.Wrapf(errRead, "%s: shard の本数がそろっていません: %s", dir, e.Name())
		}
		if _, dup := paths[k]; dup {
			return nil, xerrors.Wrapf(errRead, "%s: shard %d の報告が2つあります", dir, k)
		}
		paths[k] = filepath.Join(dir, e.Name())
	}
	if total == 0 {
		return nil, xerrors.Wrapf(errNoInput, "%s: shard の報告がありません", dir)
	}
	if len(paths) != total {
		var missing []string
		for k := 1; k <= total; k++ {
			if _, ok := paths[k]; !ok {
				missing = append(missing, strconv.Itoa(k))
			}
		}

		return nil, xerrors.Wrapf(errRead, "%s: shard %s/%d の報告がありません", dir, strings.Join(missing, ","), total)
	}
	want := assignShards(ids, total)
	seen := map[testID]int{}
	var all []verifyEntry
	for k := 1; k <= total; k++ {
		raw, err := os.ReadFile(paths[k])
		if err != nil {
			return nil, xerrors.Wrapf(errRead, "%s: %v", paths[k], err)
		}
		entries, err := parseVerify(raw)
		if err != nil {
			return nil, xerrors.Wrapf(err, "shard %d/%d", k, total)
		}
		if len(entries) == 0 {
			return nil, xerrors.Wrapf(errNoInput, "shard %d/%d が Rego のテストを1件も報告していません", k, total)
		}
		got := make([]testID, 0, len(entries))
		for _, e := range entries {
			id := testID{pkg: strings.TrimPrefix(e.Package, "data."), name: e.Name}
			if prev, dup := seen[id]; dup {
				return nil, xerrors.Wrapf(errFailed, "テスト %s が shard %d と %d の両方で報告されました", id, prev, k)
			}
			seen[id] = k
			// skip（todo_ の名前）は宣言に数えないので、割り当てと比べない。通った数にも入らない（judgeEntries）。
			if !e.Skip {
				got = append(got, id)
			}
		}
		slices.SortFunc(got, compareTestID)
		if missing, extra := diffTestIDs(want[k-1], got); len(missing)+len(extra) > 0 {
			for _, id := range missing {
				fmt.Fprintf(w, "  shard %d/%d が報告していない: %s\n", k, total, id)
			}
			for _, id := range extra {
				fmt.Fprintf(w, "  shard %d/%d に割り当てていない: %s\n", k, total, id)
			}

			return nil, xerrors.Wrapf(errFailed, "shard %d/%d の報告が割り当てと一致しません（欠け %d 件、余分 %d 件）", k, total, len(missing), len(extra))
		}
		all = append(all, entries...)
	}
	fmt.Fprintf(w, "✅ shard %d 本の報告が、割り当てと名前で一致しました\n", total)

	return all, nil
}

// diffTestIDs は、並べた want と got を突き合わせ、want にだけあるものと got にだけあるものを返します。
func diffTestIDs(want, got []testID) ([]testID, []testID) {
	var missing, extra []testID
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
