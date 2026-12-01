// Package main は、CI とイメージのビルドが入れる mise 本体を、版と sha256 の組で固定するツール。
//
//	resolve  mise.toml の min_version の版の GitHub Release から配布物の digest を取り、
//	         docker/tools/Dockerfile と .github/actions/setup-mise/action.yaml の写しを書き換える
//	check    2つの写しが宣言と一致し、互いに同じ配布物を指していることを検査する（通信しない）
//
// 版の宣言は mise.toml の min_version である（ADR-0503 決定2）。mise にとっては下限だが、このリポジトリでは
// CI とイメージが入れる版として読む。
//
// check が守るのは版の一致と、Dockerfile の amd64 と action の照合値が同じ値であることまでである。action の
// 照合値は CI が download のたびに確かめる。arm64 の照合値が配布物のものかは、resolve と手元のイメージの
// ビルドの `sha256sum -c` だけが確かめる。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/atomicwrite"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/misetoml"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	miseFile       = "mise.toml"
	dockerfile     = "docker/tools/Dockerfile"
	actionFile     = ".github/actions/setup-mise/action.yaml"
	filePerm       = 0o644
	miseRepo       = "jdx/mise"
	defaultAPIBase = "https://api.github.com"
	requestTimeout = 60 * time.Second
	// keyDigestLength は action のキャッシュキーへ埋める照合値の先頭の桁数（scripts/actions-mise-pin-lint と同じ）。
	keyDigestLength = 8
)

var (
	errUsage    = xerrors.New("usage: pin-mise <resolve|check>")
	errShape    = xerrors.New("mise の版の宣言または写しの形が想定と異なります")
	errDrift    = xerrors.New("mise の版の写しが mise.toml の宣言からずれています")
	errRelease  = xerrors.New("mise の GitHub Release から配布物の digest を取れません")
	errReplaced = xerrors.New("同じ版の mise の配布物の digest が、固定済みの値から変わっています")
)

var (
	versionRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// argMiseVersionRe は、版を `--build-arg` で外から差し替えられる形。照合値と組にならない版を拒む。
	argMiseVersionRe = regexp.MustCompile(`(?m)^\s*ARG\s+MISE_VERSION\b`)
	// cacheKeyRe は action のキャッシュキー `mise-<...>-<版>-<照合値の先頭>`。版は第2群、照合値の先頭は第4群。
	// 区切りの `-` も群に入れる —— replaceGroups は群の外の文字を書き戻さない。
	cacheKeyRe = regexp.MustCompile(`(?m)^(\s*key:\s*mise-.*-)([^-\s]+)(-)([^-\s]+)(\s*)$`)
)

// dockerPins は Dockerfile のシェル変数の写し。**ARG ではなくシェル変数にする** —— `--build-arg` で外から
// 差し替えられる照合値は、照合しているふりをしているだけになる。
type dockerPins struct {
	version, amd64, arm64 string
}

type actionPins struct {
	version, sha256, keyVersion, keyDigest string
}

// shellVarRe は `<名前>="<値>"` を捉える。`[^#\n]*?` でコメント行を除き、前置きを第1群に入れる理由は
// scripts/versions の bakedRe と同じである。
func shellVarRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^([^#\n]*?\b` + regexp.QuoteMeta(name) + `=")([^"\n]*)(")`)
}

func envVarRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^(\s*` + regexp.QuoteMeta(name) + `:\s*)(\S+)(\s*)$`)
}

func main() {
	log.SetFlags(0)

	gh := githubAPI{base: defaultAPIBase, token: os.Getenv("GITHUB_TOKEN"), client: &http.Client{Timeout: requestTimeout}}
	if err := run(context.Background(), os.Args[1:], ".", gh, os.Stdout); err != nil {
		log.Fatalf("%v", err)
	}
}

func run(ctx context.Context, args []string, root string, gh githubAPI, out io.Writer) error {
	if len(args) != 1 {
		return errUsage
	}
	if args[0] != "check" && args[0] != "resolve" {
		return xerrors.Wrap(errUsage, "unknown subcommand: "+args[0])
	}

	version, err := declaredVersion(filepath.Join(root, miseFile))
	if err != nil {
		return err
	}
	dockerPath, actionPath := filepath.Join(root, dockerfile), filepath.Join(root, actionFile)
	dockerData, err := os.ReadFile(filepath.Clean(dockerPath))
	if err != nil {
		return xerrors.Wrap(err, dockerfile)
	}
	actionData, err := os.ReadFile(filepath.Clean(actionPath))
	if err != nil {
		return xerrors.Wrap(err, actionFile)
	}
	d, err := readDockerfile(string(dockerData))
	if err != nil {
		return err
	}
	a, err := readAction(string(actionData))
	if err != nil {
		return err
	}

	if args[0] == "check" {
		if bad := check(version, d, a); len(bad) > 0 {
			fmt.Fprintf(out, "❌ pin-mise: %s（make pin-mise-resolve で反映）\n", strings.Join(bad, ", "))

			return errDrift
		}
		fmt.Fprintf(out, "✅ pin-mise: mise %s の版と照合値が Dockerfile（2件）と setup-mise（1件とキャッシュキー）に固定されています\n", version)

		return nil
	}

	amd64, arm64, err := fetchDigests(ctx, gh, version)
	if err != nil {
		return err
	}
	want := dockerPins{version: version, amd64: amd64, arm64: arm64}
	if err := detectReplaced(d, a, want); err != nil {
		return err
	}
	nextDocker, nextAction := render(string(dockerData), string(actionData), want)
	if nextDocker == string(dockerData) && nextAction == string(actionData) {
		fmt.Fprintf(out, "✅ pin-mise-resolve: mise %s は固定済みです\n", version)

		return nil
	}
	if err := atomicwrite.Apply(map[string]string{dockerPath: nextDocker, actionPath: nextAction}, filePerm); err != nil {
		return err
	}
	fmt.Fprintf(out, "✅ pin-mise-resolve: mise %s の版と照合値を %s と %s へ書きました\n", version, dockerfile, actionFile)

	return nil
}

func declaredVersion(path string) (string, error) {
	version, found, err := misetoml.MinVersionFile(path)
	if err != nil {
		return "", err
	}
	if !found {
		return "", xerrors.Wrap(errShape, miseFile+" に最上位の min_version がありません")
	}
	// 移動する版や下限の幅は Release の tag へ一意に解決できない。
	if !versionRe.MatchString(version) {
		return "", xerrors.Wrap(errShape, "min_version が x.y.z の形をしていません: "+version)
	}

	return version, nil
}

// findOne は re がちょうど1件だけ一致することを求め、その捕獲群を返します。0件は写しが消えたこと、2件以上は
// どちらが使われるかが読み手に決まらないことを意味します。
func findOne(re *regexp.Regexp, content, label string) ([]string, error) {
	m := re.FindAllStringSubmatch(content, -1)
	if len(m) != 1 {
		return nil, xerrors.Wrap(errShape, fmt.Sprintf("%s: 一致が %d 件、期待は 1 件", label, len(m)))
	}

	return m[0], nil
}

func readDockerfile(content string) (dockerPins, error) {
	if argMiseVersionRe.MatchString(content) {
		return dockerPins{}, xerrors.Wrap(errShape, dockerfile+" が ARG MISE_VERSION を持ちます（版はシェル変数の mise_version に置く）")
	}
	var got [3]string
	for i, name := range []string{"mise_version", "mise_sha256_amd64", "mise_sha256_arm64"} {
		// 引用符の無い代入や同じ行の2つ目の代入は shellVarRe が数えないが、シェルは後勝ちでそちらを使う。
		if n := countAssignments(content, name); n != 1 {
			return dockerPins{}, xerrors.Wrap(errShape, fmt.Sprintf("%s の %s: 代入が %d 件、期待は 1 件", dockerfile, name, n))
		}
		m, err := findOne(shellVarRe(name), content, dockerfile+" の "+name)
		if err != nil {
			return dockerPins{}, err
		}
		got[i] = m[2]
	}

	return dockerPins{version: got[0], amd64: got[1], arm64: got[2]}, nil
}

// countAssignments は、`#` より後ろを除いて `<名前>=` の出現を、書き方を問わず数えます。`#` で切るのは shellVarRe
// と同じ範囲を数えるためです。
func countAssignments(content, name string) int {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `=`)
	n := 0
	for _, line := range strings.Split(content, "\n") {
		code, _, _ := strings.Cut(line, "#")
		n += len(re.FindAllStringIndex(code, -1))
	}

	return n
}

func readAction(content string) (actionPins, error) {
	v, err := findOne(envVarRe("MISE_VERSION"), content, actionFile+" の MISE_VERSION")
	if err != nil {
		return actionPins{}, err
	}
	s, err := findOne(envVarRe("MISE_SHA256"), content, actionFile+" の MISE_SHA256")
	if err != nil {
		return actionPins{}, err
	}
	k, err := findOne(cacheKeyRe, content, actionFile+" のキャッシュキー")
	if err != nil {
		return actionPins{}, err
	}

	return actionPins{version: v[2], sha256: s[2], keyVersion: k[2], keyDigest: k[4]}, nil
}

// check は2つの写しを宣言と照らし、ずれを並べます。通信しないので、照合値が配布物のものかは見ません。
func check(version string, d dockerPins, a actionPins) []string {
	var bad []string
	for _, v := range []struct{ name, got string }{
		{dockerfile + " の mise_version", d.version},
		{actionFile + " の MISE_VERSION", a.version},
		{actionFile + " のキャッシュキーの版", a.keyVersion},
	} {
		if v.got != version {
			bad = append(bad, fmt.Sprintf("%s=%q（宣言は %s）", v.name, v.got, version))
		}
	}
	for _, v := range []struct{ name, got string }{
		{dockerfile + " の mise_sha256_amd64", d.amd64},
		{dockerfile + " の mise_sha256_arm64", d.arm64},
		{actionFile + " の MISE_SHA256", a.sha256},
	} {
		if !sha256Re.MatchString(v.got) {
			bad = append(bad, fmt.Sprintf("%s=%q（sha256 の形ではない）", v.name, v.got))
		}
	}
	if d.amd64 != a.sha256 {
		bad = append(bad, fmt.Sprintf("%s の mise_sha256_amd64 と %s の MISE_SHA256 が違います（同じ linux-x64 の配布物）", dockerfile, actionFile))
	}
	if len(a.sha256) < keyDigestLength || a.keyDigest != a.sha256[:keyDigestLength] {
		bad = append(bad, fmt.Sprintf("%s のキャッシュキーの %q が MISE_SHA256 の先頭 %d 桁ではありません", actionFile, a.keyDigest, keyDigestLength))
	}

	return bad
}

// githubAPI のトークンは base の宛先にだけ送る。
type githubAPI struct {
	base   string
	token  string
	client *http.Client
}

type release struct {
	Assets []struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
	} `json:"assets"`
}

// fetchDigests は Release `v<version>` の linux-x64 と linux-arm64 の配布物の sha256 を返します。
func fetchDigests(ctx context.Context, gh githubAPI, version string) (string, string, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/tags/v%s", strings.TrimRight(gh.base, "/"), miseRepo, version)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if gh.token != "" {
		req.Header.Set("Authorization", "Bearer "+gh.token)
	}

	resp, err := gh.client.Do(req)
	if err != nil {
		return "", "", xerrors.Wrap(errRelease, err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", xerrors.Wrap(errRelease, fmt.Sprintf("%s: HTTP %d", url, resp.StatusCode))
	}

	var rel release
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", "", xerrors.Wrap(errRelease, err.Error())
	}
	digests := map[string]string{}
	for _, a := range rel.Assets {
		// 同じ名前の配布物が2つある応答は、どちらが取られるかが決まらない。
		if _, dup := digests[a.Name]; dup {
			return "", "", xerrors.Wrap(errRelease, "同じ名前の配布物が2つあります: "+a.Name)
		}
		digests[a.Name] = a.Digest
	}

	var sums [2]string
	for i, arch := range []string{"x64", "arm64"} {
		asset := fmt.Sprintf("mise-v%s-linux-%s", version, arch)
		// 配布物が無い、または digest を持たないなら、照合値を空や古い値のまま残さずに止める。
		sum, ok := strings.CutPrefix(digests[asset], "sha256:")
		if !ok || !sha256Re.MatchString(sum) {
			return "", "", xerrors.Wrap(errRelease, fmt.Sprintf("%s: digest が sha256 の形ではありません: %q", asset, digests[asset]))
		}
		sums[i] = sum
	}

	return sums[0], sums[1], nil
}

// detectReplaced は、版が同じまま照合値だけが変わったことを拒みます。同じ版の配布物が差し替えられたことを
// 意味し、版上げではなく供給網の事象である —— 書き換えずに止め、人が調べる（/supply-chain-triage）。
func detectReplaced(d dockerPins, a actionPins, want dockerPins) error {
	for _, c := range []struct {
		name, version, got, want string
	}{
		{dockerfile + " の mise_sha256_amd64", d.version, d.amd64, want.amd64},
		{dockerfile + " の mise_sha256_arm64", d.version, d.arm64, want.arm64},
		{actionFile + " の MISE_SHA256", a.version, a.sha256, want.amd64},
	} {
		if c.version != want.version || !sha256Re.MatchString(c.got) || c.got == c.want {
			continue
		}

		return xerrors.Wrap(errReplaced, fmt.Sprintf("v%s の %s: 固定済み %s、Release は %s", want.version, c.name, c.got, c.want))
	}

	return nil
}

func render(dockerContent, actionContent string, want dockerPins) (string, string) {
	for name, v := range map[string]string{"mise_version": want.version, "mise_sha256_amd64": want.amd64, "mise_sha256_arm64": want.arm64} {
		dockerContent = replaceGroups(shellVarRe(name), dockerContent, map[int]string{2: v})
	}
	actionContent = replaceGroups(envVarRe("MISE_VERSION"), actionContent, map[int]string{2: want.version})
	actionContent = replaceGroups(envVarRe("MISE_SHA256"), actionContent, map[int]string{2: want.amd64})
	actionContent = replaceGroups(cacheKeyRe, actionContent, map[int]string{2: want.version, 4: want.amd64[:keyDigestLength]})

	return dockerContent, actionContent
}

// replaceGroups は re の一致のうち、values が名指す捕獲群だけを置き換えます。値の `$` は後方参照として読みません。
func replaceGroups(re *regexp.Regexp, content string, values map[int]string) string {
	return re.ReplaceAllStringFunc(content, func(m string) string {
		g := re.FindStringSubmatch(m)
		var b strings.Builder
		for i := 1; i < len(g); i++ {
			if v, ok := values[i]; ok {
				b.WriteString(v)
			} else {
				b.WriteString(g[i])
			}
		}

		return b.String()
	})
}
