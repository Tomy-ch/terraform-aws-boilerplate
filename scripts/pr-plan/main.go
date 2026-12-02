// pr-plan は、Pull Request の plan の検査の job のログから、変わる resource の一覧と件数の行を出します
// （docs/setup/bootstrap.md の「昇格の Pull Request の plan を読む」）。gh だけを起動して読み、何も書きません。
//
//	pr-plan -pr <番号> -check <検査の名前>
//
// 検査の名前が Pull Request の検査にちょうど1つ在り、その job のログに `変わる resource` の行から `Plan: ` か
// `No changes.` の行までの区間が在るときだけ、その区間を出して成功します。区間が無い、閉じない、検査が無いか
// 2つ在る、link から job を読めないときは、何も出さずに失敗します —— 読む行が無いまま成功と報せない。
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	errUsage        = xerrors.New("使い方: pr-plan -pr <番号> -check <検査の名前>")
	errCheckMissing = xerrors.New("Pull Request にその名前の検査がありません")
	errCheckTwice   = xerrors.New("Pull Request にその名前の検査が2つ以上あります")
	errJobLink      = xerrors.New("検査の link から job を読めません")
	errNoPlanLines  = xerrors.New("job のログに変わる resource の行がありません")
	errUnterminated = xerrors.New("変わる resource の行の後に、Plan: か No changes. の行がありません")
	errGH           = xerrors.New("gh の呼び出しが失敗しました")
	errGHResponse   = xerrors.New("gh の応答を読めません")

	// ghPrefix は `gh run view --log` の行の接頭辞（job・step・時刻）です。時刻の手前の [^0-9]* は BOM を吸います。
	ghPrefix = regexp.MustCompile(`^[^\t]*\t[^\t]*\t[^0-9]*[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z `)
	jobLink  = regexp.MustCompile(`/job/([0-9]+)$`)
	planEnd  = regexp.MustCompile(`^(Plan: .*|No changes\.)$`)
)

// ghFunc は gh を引数どおりに起動し、標準出力を返します。
type ghFunc func(args ...string) ([]byte, error)

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:], hostGH("gh"), os.Stdout); err != nil {
		log.Printf("❌ pr-plan: %v", err)
		os.Exit(1)
	}
}

// hostGH は、bin（名前なら PATH から探す）を子プロセスとして起動する ghFunc を返します。
func hostGH(bin string) ghFunc {
	return func(args ...string) ([]byte, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, xerrors.Wrapf(errGH, "gh を起動できません: %v", err)
		}

		var stdout, stderr bytes.Buffer

		cmd := &exec.Cmd{Path: path, Args: append([]string{bin}, args...), Stdout: &stdout, Stderr: &stderr}
		if err := cmd.Run(); err != nil {
			return nil, xerrors.Wrapf(errGH, "gh %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}

		return stdout.Bytes(), nil
	}
}

// run は引数を読み、検査の job を引き、その区間を出します。依存はすべて引数で受け取ります（scripts/README.md の Test Strategy）。
func run(args []string, gh ghFunc, out io.Writer) error {
	fs := flag.NewFlagSet("pr-plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pr := fs.String("pr", "", "Pull Request の番号")
	check := fs.String("check", "", "plan の検査の名前")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	if _, err := strconv.ParseUint(*pr, 10, 64); err != nil || *check == "" {
		return errUsage
	}

	job, err := findJob(gh, *pr, *check)
	if err != nil {
		return err
	}

	logs, err := gh("run", "view", "--job", job, "--log")
	if err != nil {
		return err
	}

	lines, err := planLines(logs)
	if err != nil {
		return xerrors.Wrapf(err, "%s（job %s）", *check, job)
	}

	for _, l := range lines {
		fmt.Fprintln(out, l)
	}

	return nil
}

// findJob は、Pull Request の検査のうち名前が check のものの job の ID を返します。
func findJob(gh ghFunc, pr, check string) (string, error) {
	raw, err := gh("pr", "checks", pr, "--json", "name,link")
	if err != nil {
		return "", err
	}

	var checks []struct {
		Name string `json:"name"`
		Link string `json:"link"`
	}
	if err := json.Unmarshal(raw, &checks); err != nil {
		return "", xerrors.Wrapf(errGHResponse, "gh pr checks: %v", err)
	}

	var links []string
	for _, c := range checks {
		if c.Name == check {
			links = append(links, c.Link)
		}
	}

	switch len(links) {
	case 0:
		return "", xerrors.Wrapf(errCheckMissing, "#%s: %s", pr, check)
	case 1:
	default:
		return "", xerrors.Wrapf(errCheckTwice, "#%s: %s（%d 件）", pr, check, len(links))
	}

	m := jobLink.FindStringSubmatch(links[0])
	if m == nil {
		return "", xerrors.Wrapf(errJobLink, "%s: %q", check, links[0])
	}

	return m[1], nil
}

// planLines は、ログの最初の `変わる resource` の行から、次の `Plan: ` か `No changes.` の行までを、接頭辞を剥がして返します。
func planLines(logs []byte) ([]string, error) {
	var (
		lines   []string
		started bool
	)

	sc := bufio.NewScanner(strings.NewReader(string(logs)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		l := ghPrefix.ReplaceAllString(sc.Text(), "")
		if !started && !strings.HasPrefix(l, "変わる resource") {
			continue
		}

		started = true
		lines = append(lines, l)

		if planEnd.MatchString(l) {
			return lines, nil
		}
	}

	if err := sc.Err(); err != nil {
		return nil, xerrors.Wrapf(errGHResponse, "ログ: %v", err)
	}

	if !started {
		return nil, errNoPlanLines
	}

	return nil, errUnterminated
}
