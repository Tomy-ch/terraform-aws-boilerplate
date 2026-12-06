package main

import (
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

// snapshot は、root の下の codexDir にあるファイルを、リポジトリ直下からの slash 区切りのパスから内容の hash への
// 写像で返します。symlink は辿らず指す先を、通常のファイルでも symlink でもないものは種別を値にする。
// codexDir が無ければ空の写像を返す。
func snapshot(root string) (map[string]string, error) {
	files := map[string]string{}
	base := filepath.Join(root, codexDir)

	if _, err := os.Lstat(base); os.IsNotExist(err) {
		return files, nil
	}

	err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		value, err := fingerprint(path, d.Type())
		if err != nil {
			return err
		}

		files[filepath.ToSlash(rel)] = value

		return nil
	})
	if err != nil {
		return nil, xerrors.Wrap(errSnapshot, err.Error())
	}

	return files, nil
}

func fingerprint(path string, mode fs.FileMode) (string, error) {
	switch {
	case mode&fs.ModeSymlink != 0:
		dest, err := os.Readlink(path)
		if err != nil {
			return "", err
		}

		return "symlink:" + dest, nil
	case mode.IsRegular():
		body, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return "", err
		}

		sum := sha256.Sum256(body)

		return "sha256:" + hex.EncodeToString(sum[:]), nil
	default:
		return "mode:" + mode.String(), nil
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

// writeReport は、対象ごとの変更と、対象の外の .codex/ の変更を out へ書きます。見たのは .codex/ の下だけで、
// その外への書き込みは git の差分で確かめることも書く。
func writeReport(out io.Writer, targets []string, inside, outside []change, lastMessage string) error {
	var b strings.Builder

	fmt.Fprintf(&b, "\n%s: 対象の変更（%s/ の下の内容の hash を起動の前後で比べた結果）\n", toolName, codexDir)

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
		fmt.Fprintf(&b, "  ❌ 対象の外の %s/ の変更（%d 件）:\n", codexDir, len(outside))

		for _, c := range outside {
			fmt.Fprintf(&b, "    %s %s\n", c.kind, c.path)
		}
	}

	fmt.Fprintf(&b, "  %s/ の外への書き込みはここでは見ていません。git status で確かめてください。\n", codexDir)
	fmt.Fprintf(&b, "  Codex の最後の応答: %s\n", lastMessage)

	_, err := io.WriteString(out, b.String())

	return err
}
