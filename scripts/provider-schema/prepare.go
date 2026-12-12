package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"terraform-aws-boilerplate/scripts/lib/atomicwrite"
	"terraform-aws-boilerplate/scripts/lib/tflock"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	dirPerm      = 0o750
	lockName     = ".terraform.lock.hcl"
	rawName      = "raw.json"
	versionsName = "versions.txt"
	fetchName    = "fetch.txt"
)

// defaultRegistry は、required_providers の source で省略できるホストです。
const defaultRegistry = "registry.terraform.io"

// addressSegment は Provider のアドレスの1段です。versions.tf の文字列へ埋めるので、引用符や改行を通しません。
var addressSegment = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*$`)

// providerAddr は `<host>/<namespace>/<type>` の形の Provider のアドレスです。
type providerAddr struct {
	full      string
	host      string
	namespace string
	name      string
}

// source は required_providers の source に書く値です。既定のレジストリならホストを省きます。
func (p providerAddr) source() string {
	if p.host == defaultRegistry {
		return p.namespace + "/" + p.name
	}

	return p.full
}

func parseProvider(addr string) (providerAddr, error) {
	parts := strings.Split(addr, "/")
	if len(parts) != 3 {
		return providerAddr{}, xerrors.Wrapf(errUsage, "-provider %q は <host>/<namespace>/<type> の形ではありません", addr)
	}
	for _, s := range parts {
		if !addressSegment.MatchString(s) {
			return providerAddr{}, xerrors.Wrapf(errUsage, "-provider %q の段 %q を使えません", addr, s)
		}
	}

	return providerAddr{full: addr, host: parts[0], namespace: parts[1], name: parts[2]}, nil
}

// lockResult は1つの lock から得たものです。found が false なら、その lock は Provider の block を持ちません。
type lockResult struct {
	found   bool
	version string
	block   []byte
}

// parseLock は lock から provider の block を探し、その version と block のバイト列を返します。
// 診断は warning を含めて1つでもあれば errLockSyntax です。
func parseLock(name string, src []byte, provider string) (lockResult, error) {
	f, diags := hclsyntax.ParseConfig(src, name, hcl.InitialPos)
	if len(diags) > 0 {
		return lockResult{}, xerrors.Wrapf(errLockSyntax, "%s", diags.Error())
	}
	// ParseConfig の body は常に *hclsyntax.Body です。
	body := f.Body.(*hclsyntax.Body)

	var res lockResult
	for _, b := range body.Blocks {
		if b.Type != "provider" || len(b.Labels) != 1 || b.Labels[0] != provider {
			continue
		}
		if res.found {
			return lockResult{}, xerrors.Wrapf(errDuplicateBlock, "%s: %s", b.TypeRange, provider)
		}
		attr, ok := b.Body.Attributes["version"]
		if !ok {
			return lockResult{}, xerrors.Wrapf(errVersion, "%s: version の属性がありません", b.TypeRange)
		}
		tmpl, ok := attr.Expr.(*hclsyntax.TemplateExpr)
		if !ok || !tmpl.IsStringLiteral() {
			return lockResult{}, xerrors.Wrapf(errVersion, "%s: version が文字列のリテラルではありません", attr.SrcRange)
		}
		v, vd := tmpl.Value(nil)
		if vd.HasErrors() {
			return lockResult{}, xerrors.Wrapf(errVersion, "%s: %s", attr.SrcRange, vd.Error())
		}
		version := v.AsString()
		if !versionPattern.MatchString(version) {
			return lockResult{}, xerrors.Wrapf(errVersion, "%s: version %q は版の形ではありません", attr.SrcRange, version)
		}
		r := b.Range()
		res = lockResult{found: true, version: version, block: append(bytes.Clone(src[r.Start.Byte:r.End.Byte]), '\n')}
	}

	return res, nil
}

// readListed は、独立に走査したファイルの一覧（hcl-tally inputs の found.txt）を1行に1件で読み、名前が
// .terraform.lock.hcl の行だけを path.Clean で正規化して返します。空行と、正規化して重なる行は errLockList です。
func readListed(p string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の読み取り", p)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var listed []string
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			return nil, xerrors.Wrapf(errLockList, "%s:%d: 空行があります", p, i+1)
		}
		c := path.Clean(line)
		if seen[c] {
			return nil, xerrors.Wrapf(errLockList, "%s:%d: %q が重複しています", p, i+1, line)
		}
		seen[c] = true
		if path.Base(c) == lockName {
			listed = append(listed, c)
		}
	}

	return listed, nil
}

// lockLister は、base の下で roots の下の lock のうち git が追跡するものを、base からの `/` 区切りの相対パスで返します。
type lockLister func(base string, roots []string) ([]string, error)

// gitLocks は、`git ls-files` が返す追跡しているファイルのうち、roots の下の .terraform.lock.hcl を返します。
func gitLocks(base string, roots []string) ([]string, error) {
	cmd := exec.CommandContext(context.Background(), "git", "ls-files", "-z")
	cmd.Dir = base
	raw, err := cmd.Output()
	if err != nil {
		return nil, xerrors.Wrapf(err, "git ls-files")
	}
	var locks []string
	for _, f := range strings.Split(string(raw), "\x00") {
		if path.Base(f) != lockName {
			continue
		}
		for _, r := range roots {
			if strings.HasPrefix(f, path.Clean(r)+"/") {
				locks = append(locks, f)

				break
			}
		}
	}

	return locks, nil
}

// ignoreChecker は、base からの `/` 区切りの相対パスのうち、リポジトリ直下の .gitignore の肯定の規則が無視するものを返します。
type ignoreChecker func(base string, paths []string) (map[string]bool, error)

// lineNumber は、git check-ignore -v が出す規則の行番号の形です。
var lineNumber = regexp.MustCompile(`^[1-9][0-9]*$`)

// rootIgnoreFile は、無視を認める規則の出所です。.git/info/exclude と core.excludesFile は個人の設定なので認めません。
const rootIgnoreFile = ".gitignore"

// gitIgnored は、paths を1回の `git check-ignore -v -z --stdin` で照会します。追跡しているファイルは、--no-index を
// 付けないので無視の対象として答えられません。否定の規則（`!` で始まる）に当たった行は、無視されないことを示すので除きます。
func gitIgnored(base string, paths []string) (map[string]bool, error) {
	if len(paths) == 0 {
		return map[string]bool{}, nil
	}
	cmd := exec.CommandContext(context.Background(), "git", "check-ignore", "-v", "-z", "--stdin")
	cmd.Dir = base
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\x00") + "\x00")
	raw, err := cmd.Output()

	return checkIgnoreResult(raw, err, paths)
}

// checkIgnoreResult は、git check-ignore の終了の仕方と出力を読みます。終了コード 1（どれも無視されない）は出力が
// 空のときだけ受けます。
func checkIgnoreResult(raw []byte, err error, paths []string) (map[string]bool, error) {
	var exit *exec.ExitError
	switch {
	case xerrors.As(err, &exit) && exit.ExitCode() == 1 && len(raw) == 0:
		return map[string]bool{}, nil
	case xerrors.As(err, &exit) && exit.ExitCode() == 1:
		return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore が「どれも無視されない」と答えつつ出力を返しました（%d バイト）", len(raw))
	case err != nil:
		return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore: %v", err)
	}

	return parseIgnored(raw, paths)
}

// parseIgnored は、`git check-ignore -v -z` の出力（`<source> NUL <linenum> NUL <pattern> NUL <pathname> NUL` の繰り返し）を
// 読みます。NUL で終わらない出力、4つずつに割り切れない出力、出所が空か行番号が正の整数でない組、照会していないパスは
// errIgnoreQuery です。
func parseIgnored(raw []byte, paths []string) (map[string]bool, error) {
	asked := map[string]bool{}
	for _, p := range paths {
		asked[p] = true
	}
	ignored := map[string]bool{}
	if len(raw) == 0 {
		return ignored, nil
	}
	if !bytes.HasSuffix(raw, []byte{0}) {
		return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore の出力が NUL で終わっていません")
	}
	fields := strings.Split(string(raw[:len(raw)-1]), "\x00")
	if len(fields)%4 != 0 {
		return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore の出力が4つずつの組に割り切れません（%d 個）", len(fields))
	}
	for i := 0; i < len(fields); i += 4 {
		source, line, pattern, name := fields[i], fields[i+1], fields[i+2], fields[i+3]
		if source == "" || !lineNumber.MatchString(line) {
			return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore の出所 %q か行番号 %q を解釈できません（%q）", source, line, name)
		}
		if !asked[name] {
			return nil, xerrors.Wrapf(errIgnoreQuery, "git check-ignore が照会していないパス %q を返しました", name)
		}
		if source == rootIgnoreFile && pattern != "" && !strings.HasPrefix(pattern, "!") {
			ignored[name] = true
		}
	}

	return ignored, nil
}

// reconcile は、git が追跡する lock の集合を、独立に走査した lock の集合と突き合わせます（ADR-0702 決定15）。
// どちらのパスも filepath.Clean で正規化してから比べます。独立の走査にだけある lock のうち、リポジトリ直下の .gitignore が
// 無視するもの（tf-gates が root でない module に置く写し）は数えません。root（[tflock.IsRoot]）の lock は、無視されても
// 数えます。.gitignore の例外が消えて、作業ツリーに残った root の lock が追跡から外れたことを、この照合だけでも落とします。
func reconcile(args, listed []string, base string, ignored ignoreChecker) error {
	inArgs := map[string]bool{}
	for _, p := range args {
		inArgs[filepath.Clean(p)] = true
	}
	inListed := map[string]bool{}
	for _, p := range listed {
		inListed[filepath.Clean(p)] = true
	}
	var onlyArgs, onlyListed []string
	for p := range inArgs {
		if !inListed[p] {
			onlyArgs = append(onlyArgs, p)
		}
	}
	for p := range inListed {
		if !inArgs[p] {
			onlyListed = append(onlyListed, p)
		}
	}
	slices.Sort(onlyArgs)
	slices.Sort(onlyListed)
	var candidates []string
	asked := map[string]bool{}
	for _, p := range onlyListed {
		if !tflock.IsRoot(path.Dir(filepath.ToSlash(p))) {
			candidates = append(candidates, p)
			asked[p] = true
		}
	}
	if len(candidates) > 0 {
		skip, err := ignored(base, candidates)
		if err != nil {
			return err
		}
		onlyListed = slices.DeleteFunc(onlyListed, func(p string) bool { return asked[p] && skip[p] })
	}
	if len(onlyArgs)+len(onlyListed) == 0 {
		return nil
	}

	return xerrors.Wrapf(errCountMismatch, "git の追跡にだけある: %v、独立の走査にだけある: %v", onlyArgs, onlyListed)
}

// versionsTF は、版を1つに固定した required_providers を返します。
func versionsTF(p providerAddr, version string) string {
	return fmt.Sprintf("terraform {\n\trequired_providers {\n\t\t%s = {\n\t\t\tsource  = %q\n\t\t\tversion = %q\n\t\t}\n\t}\n}\n",
		p.name, p.source(), version)
}

// needsFetch は、dir の schema を取り直す必要があるかを返します。既存の lock が lock と同じ内容で、
// raw.json が空でなければ取り直しません。
func needsFetch(dir string, lock []byte) (bool, error) {
	old, err := os.ReadFile(filepath.Clean(filepath.Join(dir, lockName)))
	switch {
	case xerrors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, xerrors.Wrapf(err, "%s の読み取り", filepath.Join(dir, lockName))
	}
	if !bytes.Equal(old, lock) {
		return true, nil
	}
	info, err := os.Stat(filepath.Join(dir, rawName))
	switch {
	case xerrors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, xerrors.Wrapf(err, "%s の確認", filepath.Join(dir, rawName))
	}

	return info.Size() == 0, nil
}

// prepare は、lock をすべて読み終えてから書き始めます。読めない lock が1つでもあれば何も書きません。
func prepare(args []string, stderr io.Writer, lsLocks lockLister, ignored ignoreChecker) error {
	fset := flag.NewFlagSet("provider-schema prepare", flag.ContinueOnError)
	fset.SetOutput(stderr)
	providerFlag := fset.String("provider", "", "版を取り出す Provider のアドレス（例: registry.terraform.io/hashicorp/aws）")
	outDir := fset.String("out", "", "版ごとのディレクトリを置くディレクトリ")
	base := fset.String("base", "", "走査の root と、一覧のパスの起点のディレクトリ")
	listedPath := fset.String("listed", "", "git とは独立に走査した、root の下のファイルの一覧（1行に1件。hcl-tally inputs の found.txt）")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	roots := fset.Args()
	if *providerFlag == "" || *outDir == "" || *base == "" || *listedPath == "" || len(roots) == 0 {
		return errUsage
	}
	provider, err := parseProvider(*providerFlag)
	if err != nil {
		return err
	}
	locks, err := lsLocks(*base, roots)
	if err != nil {
		return err
	}
	if len(locks) == 0 {
		return errNoLocks
	}
	listed, err := readListed(*listedPath)
	if err != nil {
		return err
	}
	if err := reconcile(locks, listed, *base, ignored); err != nil {
		return err
	}

	var versions []string
	blocks := map[string][]byte{}
	absent := 0
	for _, rel := range locks {
		src, err := os.ReadFile(filepath.Join(*base, filepath.FromSlash(rel)))
		if err != nil {
			return xerrors.Wrapf(err, "%s の読み取り", rel)
		}
		res, err := parseLock(rel, src, provider.full)
		if err != nil {
			return err
		}
		if !res.found {
			absent++

			continue
		}
		if _, ok := blocks[res.version]; !ok {
			versions = append(versions, res.version)
			blocks[res.version] = res.block
		}
	}
	if len(versions) == 0 {
		return xerrors.Wrapf(errNoVersions, "%s（lock %d 件）", provider.full, len(locks))
	}

	var fetch []string
	changes := map[string]string{
		filepath.Join(*outDir, versionsName): strings.Join(versions, "\n") + "\n",
	}
	for _, v := range versions {
		dir := filepath.Join(*outDir, v)
		stale, err := needsFetch(dir, blocks[v])
		if err != nil {
			return err
		}
		if !stale {
			continue
		}
		fetch = append(fetch, dir)
		changes[filepath.Join(dir, lockName)] = string(blocks[v])
		changes[filepath.Join(dir, "versions.tf")] = versionsTF(provider, v)
	}

	for _, dir := range fetch {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return xerrors.Wrapf(err, "%s の作成", dir)
		}
		if err := os.Remove(filepath.Join(dir, rawName)); err != nil && !xerrors.Is(err, fs.ErrNotExist) {
			return xerrors.Wrapf(err, "%s の削除", filepath.Join(dir, rawName))
		}
	}
	var list strings.Builder
	for _, dir := range fetch {
		list.WriteString(dir + "\n")
	}
	changes[filepath.Join(*outDir, fetchName)] = list.String()
	if err := os.MkdirAll(*outDir, dirPerm); err != nil {
		return xerrors.Wrapf(err, "%s の作成", *outDir)
	}
	if err := atomicwrite.Apply(changes, outPerm); err != nil {
		return xerrors.Wrapf(err, "%s への書き込み", *outDir)
	}

	fmt.Fprintf(stderr, "provider-schema prepare: %s の版 %s（lock %d 件、うち Provider の無い lock %d 件）、schema の取り直し %d 版\n",
		provider.full, strings.Join(versions, " "), len(locks), absent, len(fetch))

	return nil
}
