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
	// ErrUnsafe は、正本の本文が後続の step の環境を替えるか、失敗を成功へ変える書き方を持つこと。正本と同じ step は
	// run: の閉じた集合の外に置けるので、正本そのものがその書き方を持てば、閉じた集合を通り抜ける。
	ErrUnsafe = xerrors.New("go-modules の action の download の step が、後続の step の環境を替えるか失敗を成功へ変えます")

	// unsafeBody は、正本の本文と env の名前に置けない書き方。後続の step の環境と PATH を替えるファイルと変数（綴りを
	// 分けた GITHUB_ も拒む）と、go・シェル・git の利用者の設定、ほかのコードを読み込んで走らせる形、workflow の
	// コマンド、失敗を成功へ変える形、字面と実行が食い違うヒアドキュメントと行の継続と CR。拒否の一覧であり、
	// 正本と比べ方の書き換えは code owner の承認を要する（.github/CODEOWNERS）。
	unsafeBody = regexp.MustCompile(`GITHUB_|BASH_ENV|\b(?:eval|source|exec|trap)\b|(?:^|[;&|(]\s*)\.\s|\bgo\s+env\b|\bgit\s+config\b|~|::(?:stop-commands|add-mask|add-path|set-env|set-output)|\|\|\s*(?:true|:)|set\s+\+e|<<|\\\s*$|\r`)
	// unsafeJoined は、行を越えて失敗を成功へ変える形（行末の || の後ろの行）。
	unsafeJoined = regexp.MustCompile(`\|\|\s*\n\s*(?:true|:)\b`)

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

// Read は、action の定義の runs.steps から、本文に go -C scripts mod download を持つ step をちょうど1つ読む。その本文か
// env の名前が後続の step の環境を替えるか失敗を成功へ変える書き方（unsafeBody）を持てば ErrUnsafe。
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
	if unsafeJoined.MatchString(found[0].Run) {
		return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: 行末の || の後ろの行で失敗を成功へ変えます", path)
	}
	for _, line := range strings.Split(found[0].Run, "\n") {
		if unsafeBody.MatchString(line) {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: %q", path, strings.TrimSpace(line))
		}
	}
	for k := range found[0].Env {
		if unsafeBody.MatchString(k) {
			return Download{}, xerrors.Wrapf(ErrUnsafe, "%s: env の %s", path, k)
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

// CodeLines は、シェルの本文からコメントの行と空の行を除き、各行の前後の空白を外して改行で連ねる。
func CodeLines(run string) string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}

	return strings.Join(out, "\n")
}
