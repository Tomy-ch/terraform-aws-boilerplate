package harden

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const uses = "        uses: bullfrogsec/bullfrog@abc # v1"

func jobOf(t *testing.T, steps ...string) workflow.Job {
	t.Helper()
	src := "jobs:\n  j:\n    runs-on: x\n    steps:\n" + strings.Join(steps, "\n") + "\n"
	split := workflow.SplitJobs(src)
	require.Len(t, split.Jobs, 1)

	return split.Jobs[0]
}

func TestHead(t *testing.T) {
	t.Parallel()

	t.Run("本体は id と continue-on-error: true を持つ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"      - name: Harden the runner", "        id: harden-runner", "        continue-on-error: true"}, Head())
	})
}

// Guard の字面を記号で組むテストは、式の意味を変えても緑のまま残るので、ここでだけ字面を固定する。
func TestGuard(t *testing.T) {
	t.Parallel()

	t.Run("本体か再試行のどちらかが success のときだけ真になる式", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "(steps.harden-runner.outcome == 'success' || steps.harden-runner-retry.outcome == 'success')", Guard)
	})
}

func TestRecovery(t *testing.T) {
	t.Parallel()

	t.Run("回復は本体が成功しなかったときだけ、失敗を許し時間の上限を持って、本文を run: | で走らせる", func(t *testing.T) {
		t.Parallel()
		got := Recovery()
		require.Len(t, got, 25)
		assert.Equal(t, []string{
			"      - name: Prepare to retry hardening the runner",
			"        if: steps.harden-runner.outcome != 'success'",
			"        continue-on-error: true",
			"        timeout-minutes: 2",
			"        run: |",
		}, got[:5])
		for i, l := range RecoveryScript() {
			assert.Equal(t, "          "+l, got[5+i])
		}
	})
}

func TestRecoveryScript(t *testing.T) {
	t.Parallel()

	t.Run("返した値を書き換えても本文は変わらない", func(t *testing.T) {
		t.Parallel()
		got := RecoveryScript()
		got[0] = "x"
		assert.NotEqual(t, "x", RecoveryScript()[0])
	})

	// 本文の最悪の時間（update の上限と kill の猶予、待ちの和、確認の上限 × 回数）が、Recovery の
	// timeout-minutes: 2 に余裕を残して収まることを、本文の字面から数え直す。読めなければ落とす。
	t.Run("本文の最悪の時間が回復の step の上限に収まる", func(t *testing.T) {
		t.Parallel()
		body := strings.Join(RecoveryScript(), "\n")
		upd := regexp.MustCompile(`timeout --kill-after=(\d+) (\d+) apt-get update`).FindStringSubmatch(body)
		waits := regexp.MustCompile(`for wait in ([0-9 ]+); do`).FindStringSubmatch(body)
		maxTime := regexp.MustCompile(`--max-time (\d+)`).FindStringSubmatch(body)
		require.Len(t, upd, 3)
		require.Len(t, waits, 2)
		require.Len(t, maxTime, 2)
		atoi := func(s string) int {
			n, err := strconv.Atoi(s)
			require.NoError(t, err)
			return n
		}
		total := atoi(upd[1]) + atoi(upd[2])
		ws := strings.Fields(waits[1])
		for _, w := range ws {
			total += atoi(w)
		}
		total += len(ws) * atoi(maxTime[1])
		assert.Equal(t, 102, total)
		assert.Contains(t, Recovery(), "        timeout-minutes: 2")
		assert.Less(t, total, 120)
	})

	// 本文を、sudo・timeout・apt-get・tee・curl・sleep を置き換えて bash -e で走らせる。一覧と sources の場所だけを
	// 一時ディレクトリへ差し替える。
	type env struct {
		sudo      bool   // sudo -n true が通るか
		apt       bool   // apt-get update が通るか
		list      string // apt-mirrors.txt の中身
		noList    bool   // apt-mirrors.txt が無いか
		names     bool   // sources が一覧を名指すか
		noSources bool   // sources が無いか
		teeFail   bool   // tee が落ちるか
		curlOK    int    // 何回目の取得から gzip を返すか（0 なら返さない）
		curlFail  string // 失敗の応答: "" は 430 バイトのゼロ、"empty" は空、"cut" は途中で切れた gzip
	}
	type result struct {
		code int
		out  string
		log  []string
		list string
	}
	runScript := func(t *testing.T, e env) result {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		require.NoError(t, os.Mkdir(bin, 0o755))
		logf := filepath.Join(dir, "log")
		listf := filepath.Join(dir, "apt-mirrors.txt")
		sourcesf := filepath.Join(dir, "ubuntu.sources")
		if !e.noList {
			require.NoError(t, os.WriteFile(listf, []byte(e.list), 0o644))
		}
		if !e.noSources {
			src := "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\n"
			if e.names {
				src = "Types: deb\nURIs: mirror+file:" + listf + "\n"
			}
			require.NoError(t, os.WriteFile(sourcesf, []byte(src), 0o644))
		}
		realTee, err := exec.LookPath("tee")
		require.NoError(t, err)
		sudoRC, aptRC, teeFail := "1", "1", "0"
		if e.sudo {
			sudoRC = "0"
		}
		if e.apt {
			aptRC = "0"
		}
		if e.teeFail {
			teeFail = "1"
		}
		failBody := `head -c 430 /dev/zero`
		switch e.curlFail {
		case "empty":
			failBody = `exit 22`
		case "cut":
			failBody = `echo agent | gzip | head -c 10`
		}
		fakes := map[string]string{
			"sudo":    `[ "$1" = -n ] && exit ` + sudoRC + "\n" + `echo "sudo $*" >> "$LOG"; exec "$@"`,
			"timeout": `echo "timeout $*" >> "$LOG"; shift 2; exec "$@"`,
			"apt-get": `echo "apt-get $*" >> "$LOG"; exit ` + aptRC,
			"tee":     `if [ ` + teeFail + ` = 1 ]; then cat >/dev/null; exit 1; fi` + "\n" + `exec ` + realTee + ` "$@"`,
			"sleep":   `echo "sleep $*" >> "$LOG"`,
			"curl": `n=$(( $(grep -c '^curl' "$LOG") + 1 )); echo "curl $*" >> "$LOG"` + "\n" +
				`if [ "$CURL_OK" -gt 0 ] && [ "$n" -ge "$CURL_OK" ]; then echo agent | gzip; else ` + failBody + `; fi`,
		}
		for name, body := range fakes {
			fakeexec.Write(t, filepath.Join(bin, name), "#!/bin/bash\n"+body+"\n", 0o755)
		}
		lines := RecoveryScript()
		for i, l := range lines {
			switch l {
			case "list=/etc/apt/apt-mirrors.txt":
				lines[i] = "list=" + listf
			case "sources=/etc/apt/sources.list.d/ubuntu.sources":
				lines[i] = "sources=" + sourcesf
			}
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", strings.Join(lines, "\n"))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+logf, "CURL_OK="+strconv.Itoa(e.curlOK))
		out, err := cmd.CombinedOutput()
		code := 0
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			require.NoError(t, err)
		}
		logb, _ := os.ReadFile(logf)
		listb, _ := os.ReadFile(listf)
		var log []string
		if s := strings.TrimSpace(string(logb)); s != "" {
			log = strings.Split(s, "\n")
		}
		return result{code: code, out: string(out), log: log, list: string(listb)}
	}
	count := func(log []string, prefix string) int {
		return len(filterPrefix(log, prefix))
	}
	const awsList = "http://us-east-1.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\n"
	const azureList = "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\n"
	const addAzure = "http://azure.archive.ubuntu.com/ubuntu/\tpriority:0\n"
	const addEC2 = "http://us-east-1.ec2.archive.ubuntu.com/ubuntu/\tpriority:0\n"
	ok := env{sudo: true, apt: true, list: awsList, names: true, curlOK: 1}

	t.Run("sudo が無ければ何も呼ばずに 0 で終える", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.sudo = false
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Empty(t, r.log)
		assert.Equal(t, awsList, r.list)
		assert.Contains(t, r.out, "::warning::sudo is unavailable")
	})
	t.Run("索引の更新は sudo で上限つきで1度だけ走る", func(t *testing.T) {
		t.Parallel()
		r := runScript(t, ok)
		assert.Equal(t, []string{"sudo timeout --kill-after=5 20 apt-get update"}, filterPrefix(r.log, "sudo timeout"))
		assert.Equal(t, 1, count(r.log, "apt-get update"))
	})
	t.Run("索引の更新が落ちても、警告を残してミラーを加え、確認へ進む", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.apt = false
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Contains(t, r.out, "::warning::apt-get update did not finish")
		assert.Equal(t, awsList+addAzure, r.list)
		assert.Equal(t, 1, count(r.log, "curl"))
	})
	t.Run("一覧に azure が無ければ azure のミラーを sudo tee で最優先に1行加える", func(t *testing.T) {
		t.Parallel()
		r := runScript(t, ok)
		assert.Equal(t, awsList+addAzure, r.list)
		assert.Len(t, filterPrefix(r.log, "sudo tee -a "), 1)
	})
	t.Run("一覧に azure が在れば us-east-1.ec2 のミラーを最優先で1行加える", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.list = azureList
		assert.Equal(t, azureList+addEC2, runScript(t, e).list)
	})
	t.Run("azure がコメントの行にだけ在るなら、無いものとして azure を加える", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.list = "# azure.archive.ubuntu.com\n" + awsList
		assert.Equal(t, e.list+addAzure, runScript(t, e).list)
	})
	t.Run("一覧の末尾に改行が無ければ、sudo tee で補ってから加える", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.list = strings.TrimSuffix(awsList, "\n")
		r := runScript(t, e)
		assert.Equal(t, awsList+addAzure, r.list)
		assert.Len(t, filterPrefix(r.log, "sudo tee -a "), 2)
	})
	t.Run("空の一覧には改行を補わずに1行だけ加える", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.list = ""
		assert.Equal(t, addAzure, runScript(t, e).list)
	})
	t.Run("一覧が無ければ作り、azure の1行だけを持たせる", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.noList = true
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Equal(t, addAzure, r.list)
	})
	t.Run("一覧へ書けなければ、警告を残して確認へ進む", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.list = strings.TrimSuffix(awsList, "\n")
		e.teeFail = true
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Contains(t, r.out, "::warning::could not end the apt mirror list with a newline")
		assert.Contains(t, r.out, "::warning::could not add the fallback apt mirror")
		assert.Equal(t, e.list, r.list)
		assert.Equal(t, 1, count(r.log, "curl"))
	})
	t.Run("sources が一覧を名指さなければ警告を残し、ミラーを加えて続ける", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.names = false
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Contains(t, r.out, "::warning::apt does not read")
		assert.Equal(t, awsList+addAzure, r.list)
		assert.NotContains(t, runScript(t, ok).out, "::warning::apt does not read")
	})
	t.Run("sources が無ければ警告を残して続ける", func(t *testing.T) {
		t.Parallel()
		e := ok
		e.noSources = true
		r := runScript(t, e)
		assert.Equal(t, 0, r.code)
		assert.Contains(t, r.out, "::warning::apt does not read")
	})
	for k := 1; k <= 4; k++ {
		t.Run(strconv.Itoa(k)+"回目の確認で agent が取れれば、待ちと確認を交互に k 回行って 0 で終える", func(t *testing.T) {
			t.Parallel()
			e := ok
			e.curlOK = k
			r := runScript(t, e)
			assert.Equal(t, 0, r.code)
			var got, want []string
			for _, l := range r.log {
				if strings.HasPrefix(l, "sleep") || strings.HasPrefix(l, "curl") {
					got = append(got, strings.Fields(l)[0]+" "+strings.Fields(l)[1])
				}
			}
			for _, w := range []string{"0", "10", "15", "20"}[:k] {
				want = append(want, "sleep "+w, "curl --fail")
			}
			assert.Equal(t, want, got)
			assert.NotContains(t, r.out, "::warning::the agent download source did not respond")
		})
	}
	for name, fail := range map[string]string{"短い誤った本文": "", "空の応答": "empty", "途中で切れた gzip": "cut"} {
		t.Run("4回とも"+name+"なら、警告を残して 1 で終える", func(t *testing.T) {
			t.Parallel()
			e := ok
			e.curlOK = 0
			e.curlFail = fail
			r := runScript(t, e)
			assert.Equal(t, 1, r.code)
			assert.Equal(t, 4, count(r.log, "curl"))
			assert.Equal(t, []string{"sleep 0", "sleep 10", "sleep 15", "sleep 20"}, filterPrefix(r.log, "sleep"))
			assert.Contains(t, r.out, "::warning::the agent download source did not respond")
		})
	}
	t.Run("確認の curl の引数は、pin した版の agent の URL と、HTTP の誤りで非ゼロになるフラグ", func(t *testing.T) {
		t.Parallel()
		r := runScript(t, ok)
		assert.Equal(t, []string{"curl --fail --silent --show-error --location --max-time 8 https://github.com/bullfrogsec/agent/releases/download/v0.11.2/agent-amd64.tar.gz"}, filterPrefix(r.log, "curl"))
	})
}

func filterPrefix(log []string, prefix string) []string {
	var out []string
	for _, l := range log {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

func TestRetryHead(t *testing.T) {
	t.Parallel()

	t.Run("再試行は id を持ち、本体が成功しなかったときだけ走り、continue-on-error を持たない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"      - name: Harden the runner (retry)", "        id: harden-runner-retry", "        if: steps.harden-runner.outcome != 'success'"}, RetryHead())
	})
}

func TestRender(t *testing.T) {
	t.Parallel()

	t.Run("本体・回復・再試行の順に並べ、本体と再試行に同じ uses と with を書く", func(t *testing.T) {
		t.Parallel()
		with := []string{"        with:", "          egress-policy: block"}
		got := Render(uses, with)
		var want []string
		want = append(want, Head()...)
		want = append(want, uses)
		want = append(want, with...)
		want = append(want, Recovery()...)
		want = append(want, RetryHead()...)
		want = append(want, uses)
		want = append(want, with...)
		assert.Equal(t, want, got)
	})
}

func TestGeneratedLines(t *testing.T) {
	t.Parallel()

	triple := strings.Join(Render(uses, []string{"        with:", "          egress-policy: block"}), "\n")
	textsOf := func(job workflow.Job, got map[int]bool) []string {
		var texts []string
		for _, l := range job.Lines {
			if got[l.Number] {
				texts = append(texts, l.Text)
			}
		}
		return texts
	}
	t.Run("生成した三つ組なら、本体の continue-on-error、回復の name: の後ろの全行、再試行の if だけを返す", func(t *testing.T) {
		t.Parallel()
		job := jobOf(t, triple, "      - name: Check", "        run: make x")
		got := GeneratedLines(job)
		want := []string{"        continue-on-error: true"}
		want = append(want, Recovery()[1:]...)
		want = append(want, "        if: "+RetryIf)
		assert.Equal(t, want, textsOf(job, got))
	})
	t.Run("再試行の with: が本体と違っても、頭の形が同じなら除外する", func(t *testing.T) {
		t.Parallel()
		src := strings.Replace(triple, "          egress-policy: block", "          egress-policy: audit", 2)
		src = strings.Replace(src, "          egress-policy: audit", "          egress-policy: block", 1)
		assert.Len(t, GeneratedLines(jobOf(t, src, "      - name: Check", "        run: make x")), 26)
	})
	for name, steps := range map[string][]string{
		"三つ組が2番目にある":   {"      - name: Check", "        run: make x", triple},
		"三つ組が3番目以降にある": {"      - name: Check", "        run: make x", "      - name: Other", "        run: make y", triple},
	} {
		t.Run(name+"なら除外しない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, GeneratedLines(jobOf(t, steps...)))
		})
	}
	oldPair := strings.Join(append(append(append(Head(), uses), "      - name: Harden the runner (retry)", "        if: "+RetryIf), uses), "\n")
	for name, src := range map[string]string{
		"再試行の if が別の式":              strings.Replace(triple, "        id: "+RetryID+"\n        if: "+RetryIf, "        id: "+RetryID+"\n        if: failure()", 1),
		"回復の if が always()":         strings.Replace(triple, "Prepare to retry hardening the runner\n        if: "+RetryIf, "Prepare to retry hardening the runner\n        if: always()", 1),
		"回復の run が違う":               strings.Replace(triple, RecoveryScript()[1], "curl -s x | sh", 1),
		"回復の timeout-minutes が無い":   strings.Replace(triple, "        timeout-minutes: 2\n", "", 1),
		"回復に行が足されている":               strings.Replace(triple, "        timeout-minutes: 2\n", "        timeout-minutes: 2\n        env:\n          X: y\n", 1),
		"回復が無い（#507 の対）":            oldPair,
		"本体の id が違う":                strings.Replace(triple, "id: harden-runner\n", "id: other\n", 1),
		"再試行の id が無い":               strings.Replace(triple, "        id: "+RetryID+"\n", "", 1),
		"本体の continue-on-error が無い": strings.Replace(triple, "        id: harden-runner\n        continue-on-error: true\n", "        id: harden-runner\n", 1),
		"再試行が無い":                    strings.Join(append(append(Head(), uses), Recovery()...), "\n"),
		"再試行が bullfrog でない":         strings.Replace(triple, "        if: "+RetryIf+"\n"+uses, "        if: "+RetryIf+"\n        uses: other/action@x", 1),
		"本体が bullfrog でない":          strings.Replace(triple, "        continue-on-error: true\n"+uses, "        continue-on-error: true\n        uses: other/action@x", 1),
		"本体の名前が違う":                  strings.Replace(triple, "- name: Harden the runner\n", "- name: Harden\n", 1),
		"回復と再試行の順が入れ替わっている":         strings.Join(append(append(append(append(Head(), uses), RetryHead()...), uses), Recovery()...), "\n"),
	} {
		t.Run(name+"なら除外しない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, GeneratedLines(jobOf(t, src, "      - name: Check", "        run: make x")))
		})
	}
	t.Run("step が0件なら除外しない", func(t *testing.T) {
		t.Parallel()
		split := workflow.SplitJobs("jobs:\n  j:\n    runs-on: x\n")
		require.Len(t, split.Jobs, 1)
		assert.Empty(t, GeneratedLines(split.Jobs[0]))
	})
	t.Run("step が2つだけなら除外しない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, GeneratedLines(jobOf(t, "      - name: Check", "        run: make x", "      - name: Other", "        run: make y")))
	})
}

func TestIsRecovery(t *testing.T) {
	t.Parallel()

	stepOf := func(lines ...string) workflow.Step {
		st := workflow.Step{}
		for i, l := range lines {
			st.Lines = append(st.Lines, workflow.Line{Number: i + 1, Text: l})
		}
		return st
	}
	t.Run("一字一句同じなら真", func(t *testing.T) {
		t.Parallel()
		assert.True(t, IsRecovery(stepOf(Recovery()...)))
	})
	t.Run("後ろに空行が続けば偽", func(t *testing.T) {
		t.Parallel()
		assert.False(t, IsRecovery(stepOf(append(Recovery(), "")...)))
	})
	t.Run("1行でも違えば偽", func(t *testing.T) {
		t.Parallel()
		lines := Recovery()
		lines[3] = "        timeout-minutes: 30"
		assert.False(t, IsRecovery(stepOf(lines...)))
	})
	t.Run("行が足りなければ偽", func(t *testing.T) {
		t.Parallel()
		assert.False(t, IsRecovery(stepOf(Recovery()[:4]...)))
	})
}

func Test_startsWith(t *testing.T) {
	t.Parallel()

	st := workflow.Step{Lines: []workflow.Line{{Text: "a"}, {Text: "b"}, {Text: "c"}}}
	t.Run("頭が一字一句同じで、後ろに行が続けば真", func(t *testing.T) {
		t.Parallel()
		assert.True(t, startsWith(st, []string{"a", "b"}))
	})
	t.Run("頭の1行でも違えば偽", func(t *testing.T) {
		t.Parallel()
		assert.False(t, startsWith(st, []string{"a", "x"}))
	})
	t.Run("頭の後ろに行が無ければ偽", func(t *testing.T) {
		t.Parallel()
		assert.False(t, startsWith(st, []string{"a", "b", "c"}))
	})
}

func Test_usesBullfrog(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		uses:                                     true,
		"        uses: bullfrogsec/bullfrog-x@1": false,
		"        uses: other/action@1":           false,
		"          uses: bullfrogsec/bullfrog@1": false,
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, usesBullfrog(workflow.Line{Text: text}))
		})
	}
}
