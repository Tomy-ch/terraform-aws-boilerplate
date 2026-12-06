package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// change は、起動の前後で変わったファイル 1 件。kind は A（足された）・M（変わった）・D（消えた）。
type change struct {
	kind string
	path string
}

// snapshot は、root の作業ツリーのうち .gitignore が無視しないファイル（追跡しているものと、追跡していないもの）を、
// リポジトリ直下からの slash 区切りのパスから fingerprint の値への写像で返します。一覧にあって作業ツリーに無いもの
// （消された追跡ファイル）は写像に入れない。ファイルは root で開いた os.Root を通して読み、途中の symlink が root の
// 外へ出るパスは読まずに errSnapshot にする。git を起動できない・一覧を解釈できない・一覧が空なら errSnapshot に
// する —— 何も見ずに変更なしと言わない。
func snapshot(ctx context.Context, root string, list listFunc) (map[string]string, error) {
	out, err := list(ctx, root)
	if err != nil {
		return nil, xerrors.Wrap(errSnapshot, err.Error())
	}

	paths, err := parseFileList(out)
	if err != nil {
		return nil, err
	}

	tree, err := os.OpenRoot(root)
	if err != nil {
		return nil, xerrors.Wrap(errSnapshot, err.Error())
	}
	defer func() { _ = tree.Close() }()

	files := make(map[string]string, len(paths))

	for _, rel := range paths {
		name := filepath.Clean(filepath.FromSlash(rel))

		info, err := tree.Lstat(name)
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return nil, xerrors.Wrap(errSnapshot, err.Error())
		}

		value, err := fingerprint(tree, name, info.Mode())
		if err != nil {
			return nil, xerrors.Wrap(errSnapshot, err.Error())
		}

		files[rel] = value
	}

	return files, nil
}

// parseFileList は、`git ls-files -z` の出力をパスの列にします。空の出力、NUL で終わらない出力、空のパス、
// root の外を指すパスは errSnapshot にする。
func parseFileList(out []byte) ([]string, error) {
	if len(out) == 0 {
		return nil, xerrors.Wrap(errSnapshot, "git ls-files が 1 件も返しません")
	}

	body, ok := strings.CutSuffix(string(out), "\x00")
	if !ok {
		return nil, xerrors.Wrap(errSnapshot, "git ls-files の出力が NUL で終わっていません")
	}

	paths := strings.Split(body, "\x00")

	for _, p := range paths {
		if !filepath.IsLocal(filepath.FromSlash(strings.TrimSuffix(p, "/"))) {
			return nil, xerrors.Wrapf(errSnapshot, "git ls-files が解釈できないパスを返しました: %q", p)
		}
	}

	return paths, nil
}

// fingerprint は、tree の中の name を mode（Lstat の結果）に応じて値にします。symlink は辿らずに指す先、通常の
// ファイルは内容の sha256 と実行権のビット、どちらでもないものは種別を値にする。
func fingerprint(tree *os.Root, name string, mode fs.FileMode) (string, error) {
	switch {
	case mode&fs.ModeSymlink != 0:
		dest, err := tree.Readlink(name)
		if err != nil {
			return "", err
		}

		return "symlink:" + dest, nil
	case mode.IsRegular():
		body, err := tree.ReadFile(name)
		if err != nil {
			return "", err
		}

		sum := sha256.Sum256(body)

		return fmt.Sprintf("sha256:%s exec:%03o", hex.EncodeToString(sum[:]), mode.Perm()&0o111), nil
	default:
		return "mode:" + mode.Type().String(), nil
	}
}

// diffSnapshots は、before と after の差をパスの順に返します。
func diffSnapshots(before, after map[string]string) []change {
	var changes []change

	for path, value := range after {
		old, ok := before[path]

		switch {
		case !ok:
			changes = append(changes, change{kind: "A", path: path})
		case old != value:
			changes = append(changes, change{kind: "M", path: path})
		}
	}

	for path := range before {
		if _, ok := after[path]; !ok {
			changes = append(changes, change{kind: "D", path: path})
		}
	}

	slices.SortFunc(changes, func(a, b change) int { return strings.Compare(a.path, b.path) })

	return changes
}

func partition(changes []change, targets []string) (inside, outside []change) {
	for _, c := range changes {
		if slices.ContainsFunc(targets, func(t string) bool { return within(c.path, t) }) {
			inside = append(inside, c)
		} else {
			outside = append(outside, c)
		}
	}

	return inside, outside
}

func within(path, target string) bool {
	return path == target || strings.HasPrefix(path, target+"/")
}

// writeReport は、対象ごとの変更と、対象の外の変更を out へ書きます。見ていない範囲も書く。
func writeReport(out io.Writer, targets []string, inside, outside []change, lastMessage string) error {
	var b strings.Builder

	fmt.Fprintf(&b, "\n%s: 対象の変更（作業ツリーの、.gitignore が無視しないファイルの内容の hash と実行権を起動の前後で比べた結果）\n", toolName)

	for _, target := range targets {
		var lines []string

		for _, c := range inside {
			if within(c.path, target) {
				lines = append(lines, "    "+c.kind+" "+c.path)
			}
		}

		if len(lines) == 0 {
			fmt.Fprintf(&b, "  変更なし: %s\n", target)

			continue
		}

		fmt.Fprintf(&b, "  変更あり: %s（%d 件）\n%s\n", target, len(lines), strings.Join(lines, "\n"))
	}

	if len(outside) > 0 {
		fmt.Fprintf(&b, "  ❌ 対象の外の変更（%d 件）:\n", len(outside))

		for _, c := range outside {
			fmt.Fprintf(&b, "    %s %s\n", c.kind, c.path)
		}

		b.WriteString("  対象の外の変更は戻していません。作業ツリーに残っているので、git status と git diff で確かめて戻してください。\n")
	}

	b.WriteString("  .gitignore が無視するもの（tmp/ を含む）と .git/ の中は見ていません。\n")
	fmt.Fprintf(&b, "  Codex の最後の応答: %s\n", lastMessage)

	_, err := io.WriteString(out, b.String())

	return err
}
