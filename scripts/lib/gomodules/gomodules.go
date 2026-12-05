// Package gomodules は、CI が Go のモジュールを取る composite action（.github/actions/go-modules）の、再試行つきの
// download の step を正本として読み、workflow の step がそれと同じかを判定します。PR の木ではない commit を checkout
// する job は、その木に action が在るとは限らないので、同じ step を inline で持つ（go-modules-lint が求める）。ほかの
// 検査がその job の run: を閉じた集合に限るとき、この step だけを認める判定をここに1つ置く。
package gomodules

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"

	"gopkg.in/yaml.v3"
)

// ActionFile は、リポジトリ直下からの go-modules の action の定義の位置。
const ActionFile = ".github/actions/go-modules/action.yaml"

// downloadCmd は、download の step の本文が持つコマンド。これを持つ step が正本である。
const downloadCmd = "go -C scripts mod download"

var (
	// ErrUnreadable は、action の定義を読めないか、download の step がちょうど1つでないこと。
	ErrUnreadable = xerrors.New("go-modules の action の download の step を読めません")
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

// Read は、action の定義の runs.steps から、本文に go -C scripts mod download を持つ step をちょうど1つ読む。
func Read(path string) (Download, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: %v", path, err)
	}
	var doc struct {
		Runs struct {
			Steps []struct {
				Env map[string]string `yaml:"env"`
				Run string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: %v", path, err)
	}
	var found []Download
	for _, s := range doc.Runs.Steps {
		if strings.Contains(s.Run, downloadCmd) {
			found = append(found, New(s.Env, s.Run))
		}
	}
	if len(found) != 1 {
		return Download{}, xerrors.Wrapf(ErrUnreadable, "%s: download の step が %d 件です", path, len(found))
	}

	return found[0], nil
}

// Same は、env がちょうど正本の名前と値を持ち、本文がコメントと前後の空白を除いて正本と同じかを返す。
func (d Download) Same(env map[string]string, run string) bool {
	if d.code == "" || len(env) != len(d.env) {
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
	if n == nil || n.Kind != yaml.MappingNode {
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
