// Package gomodules は、CI が Go のモジュールを取る composite action（.github/actions/go-modules）の、再試行つきの
// download の step を正本として読み、workflow の step がそれと同じかを判定します。PR の木ではない commit を checkout
// する job は、その木に action が在るとは限らないので、同じ step を inline で持つ（go-modules-lint が求める）。ほかの
// 検査がその job の run: を閉じた集合に限るとき、この step だけを認める判定をここに1つ置く。
package gomodules

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"

	"gopkg.in/yaml.v3"
)

// ActionFile は、リポジトリ直下からの go-modules の action の定義の位置。
const ActionFile = ".github/actions/go-modules/action.yaml"

// DownloadCmd は、download の step の本文が持つコマンド。これを持つ step が正本である。
const DownloadCmd = "go -C scripts mod download"

var (
	// ErrUnreadable は、action の定義を読めないか、download の step がちょうど1つでないこと。
	ErrUnreadable = xerrors.New("go-modules の action の download の step を読めません")
	// ErrUnsafe は、正本の step が許した形の外に在ること。正本と同じ step は run: の閉じた集合の外に置けるので、正本が
	// 許した形の外の行を持てば、閉じた集合を通り抜ける。
	ErrUnsafe = xerrors.New("go-modules の action の download の step が、許した形の外に在ります")

	// allowedLines は、正本の本文（コメントの行と空の行を除き、各行の前後の空白を外したもの）の各行が当たらなければ
	// ならない形。正本と同じ step は run: の閉じた集合の外に置けるので、本文は再試行つきの download とその報告のほかに
	// 何もしない形に閉じる。拒む形を数え上げると、綴りを分けた書き込みや行を越える握り潰しが抜ける。本文を変えるときは、
	// この一覧も変える。
	allowedLines = []*regexp.Regexp{
		regexp.MustCompile(`^set -euo pipefail$`),
		regexp.MustCompile(`^for attempt in \$\(seq 1 "\$ATTEMPTS"\); do$`),
		regexp.MustCompile(`^if go -C scripts mod download; then$`),
		regexp.MustCompile(`^if \[ "\$attempt" -lt "\$ATTEMPTS" \]; then$`),
		regexp.MustCompile(`^wait=\$\(\(DELAY_SECONDS \* attempt\)\)$`),
		regexp.MustCompile(`^echo "go mod download failed \(attempt \$\{attempt\}/\$\{ATTEMPTS\}\); retrying in \$\{wait\}s"$`),
		regexp.MustCompile(`^sleep "\$wait"$`),
		regexp.MustCompile(`^echo "::error::go mod download failed \$\{ATTEMPTS\} times"$`),
		regexp.MustCompile(`^exit [01]$`),
		regexp.MustCompile(`^fi$`),
		regexp.MustCompile(`^done$`),
	}
	// allowedEnv は、正本の env の名前と値の形。再試行の回数と待ちの秒の、10進の整数だけを持つ。
	allowedEnv = map[string]bool{"ATTEMPTS": true, "DELAY_SECONDS": true}
	envValue   = regexp.MustCompile(`^[0-9]+$`)

	// actionKeys は、正本の step が持てる key。if・continue-on-error・working-directory を持つ正本は、失敗か skip を成功と
	// して扱うので読まない。
	actionKeys = map[string]bool{"name": true, "id": true, "shell": true, "env": true, "run": true}
)

// Download は、正本の download の step の env と、コメントと前後の空白を除いた本文。
type Download struct {
	env  map[string]string
	code string
}

// New は、env と本文から Download を作る。
func New(env map[string]string, run string) Download {
	return Download{env: env, code: CodeLines(run)}
}

// actionStep は、action の runs.steps の step のうち、正本の判定が読む値。
type actionStep struct {
	Shell string            `yaml:"shell"`
	Env   map[string]string `yaml:"env"`
	Run   string            `yaml:"run"`
	keys  []string
}

// Read は、action の定義の runs.steps から、本文に go -C scripts mod download を持つ step をちょうど1つ読む。本文の行が
// allowedLines の外に在るか、env が allowedEnv の形でなければ ErrUnsafe。
func Read(path string) (Download, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: %v", path, err)
	}
	var doc struct {
		Runs struct {
			Steps []yaml.Node `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: %v", path, err)
	}
	var found []actionStep
	for _, n := range doc.Runs.Steps {
		// alias の step は key を持たずに見え、key の検査を通り抜けるので、正本の候補にも anchor・alias などを許さない。
		if n.Kind != yaml.MappingNode || !plain(&n) {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s:%d: step が anchor・alias・merge key・明示の tag・重複した key の無い mapping ではありません", path, n.Line)
		}
		var s actionStep
		if err := n.Decode(&s); err != nil {
			return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: %v", path, err)
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			s.keys = append(s.keys, n.Content[i].Value)
		}
		// コメントの行に書いたコマンドは数えない。
		if strings.Contains(CodeLines(s.Run), DownloadCmd) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: download の step が %d 件です", path, len(found))
	}
	if found[0].Shell != "bash" {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: download の step の shell が bash ではありません（%q）", path, found[0].Shell)
	}
	for _, k := range found[0].keys {
		if !actionKeys[k] {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: download の step の %s:", path, k)
		}
	}
	// CR は行の切れ目の読みを替え、前後の空白を外すと消えるので、外す前に拒む。
	if strings.Contains(found[0].Run, "\r") {
		return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: 本文が CR を持ちます", path)
	}
	for _, line := range strings.Split(CodeLines(found[0].Run), "\n") {
		if !slices.ContainsFunc(allowedLines, func(re *regexp.Regexp) bool { return re.MatchString(line) }) {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: 許した形に無い行です: %q", path, line)
		}
	}
	if len(found[0].Env) != len(allowedEnv) {
		return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: env は ATTEMPTS と DELAY_SECONDS だけを持ちます", path)
	}
	for k, v := range found[0].Env {
		if !allowedEnv[k] || !envValue.MatchString(v) {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: env の %s=%q は許した形にありません", path, k, v)
		}
	}

	return New(found[0].Env, found[0].Run), nil
}

// ReadBeside は、workflow のディレクトリ（workflowsDir）の隣の actions/go-modules の action から正本を読む。action が
// 無ければゼロ値を返し、正本と同じ step を何も認めない（落ちる側）。在るのに読めないのは Read の誤り。
func ReadBeside(workflowsDir string) (Download, error) {
	path := filepath.Join(workflowsDir, "..", "actions", "go-modules", "action.yaml")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return Download{}, nil
	}

	return Read(path)
}

// Same は、env がちょうど正本の名前と値を持ち、本文がコメントと前後の空白を除いて正本と同じかを返す。
func (d Download) Same(env map[string]string, run string) bool {
	// CR は行の切れ目の読みを替え、CodeLines の空白の除去で消えるので、持つ本文は同じとみなさない。
	if d.code == "" || len(env) != len(d.env) || strings.Contains(run, "\r") {
		return false
	}
	for k, v := range d.env {
		if got, ok := env[k]; !ok || got != v {
			return false
		}
	}

	return CodeLines(run) == d.code
}

// stepKeys は、正本と同じとみなす step が持てる key。if・continue-on-error・working-directory・id・uses などを持てば、
// 正本と同じ振る舞いとはみなさない。
var stepKeys = map[string]bool{"name": true, "shell": true, "env": true, "run": true}

// MatchNode は、step の mapping の node が正本の download と同じかを返す。key は name・shell・env・run だけで、
// shell は bash、env と run は Same で比べる。
func (d Download) MatchNode(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.MappingNode || !plain(n) {
		return false
	}
	var shell, run string
	env := map[string]string{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if !stepKeys[k.Value] {
			return false
		}
		switch k.Value {
		case "shell":
			shell = v.Value
		case "run":
			if v.Kind != yaml.ScalarNode {
				return false
			}
			run = v.Value
		case "env":
			if v.Kind != yaml.MappingNode {
				return false
			}
			for j := 0; j+1 < len(v.Content); j += 2 {
				if v.Content[j+1].Kind != yaml.ScalarNode {
					return false
				}
				env[v.Content[j].Value] = v.Content[j+1].Value
			}
		}
	}

	return shell == "bash" && d.Same(env, run)
}

// plain は、node とその下が anchor・alias・merge key・明示の tag・重複した key を持たないことを返す。alias の node の
// Value は参照先の値ではなく anchor の名前で、GitHub は参照先の値として読むので、字面の比べ方と実行が食い違う。
func plain(n *yaml.Node) bool {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Value == "<<" || seen[k.Value] {
				return false
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if !plain(c) {
			return false
		}
	}

	return true
}

// MatchStep は、workflow の step（行の並び）が正本の download と同じかを返す。読めない step は同じとみなさない。
func (d Download) MatchStep(s workflow.Step) bool {
	if len(s.Lines) == 0 {
		return false
	}
	var b bytes.Buffer
	for i, l := range s.Lines {
		text := l.Text
		if i == 0 {
			// 一覧の項目の記号を外し、mapping として読む。
			idx := strings.Index(text, "- ")
			if idx < 0 {
				return false
			}
			text = text[:idx] + "  " + text[idx+2:]
		}
		b.WriteString(text)
		b.WriteByte('\n')
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b.Bytes(), &doc); err != nil || len(doc.Content) != 1 {
		return false
	}

	return d.MatchNode(doc.Content[0])
}

// StepLines は、job の step のうち正本の download と同じものの行番号の集合を返す。
func (d Download) StepLines(j workflow.Job) map[int]bool {
	out := map[int]bool{}
	for _, s := range workflow.SplitSteps(j) {
		if d.MatchStep(s) {
			for _, l := range s.Lines {
				out[l.Number] = true
			}
		}
	}

	return out
}

// CodeLines は、シェルの本文からコメントの行と空の行を除き、各行の前後の space と tab を外して改行で連ねる。
func CodeLines(run string) string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		// bash が語の区切りとする空白（space と tab）だけを外す。NBSP などを外すと、bash が読む語と比べる行がずれる。
		if t := strings.Trim(line, " \t"); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}

	return strings.Join(out, "\n")
}
