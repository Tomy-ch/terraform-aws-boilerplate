package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workdir"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// VPC Block Public Access の create が taint されたときに、所有者（人）が手元から state だけを直す入口
// （local.mk の local-bpa-reimport-<env>）の段。v1.0.0 で削除: #141
//
// provider の waiter は、Modify の直後の Describe が default-state を返すと、AWS 側の設定は進んでいるのに create を
// 失敗にして taint する（hashicorp/terraform-provider-aws の #49517・#50832）。taint された state は region に provider の
// 既定の region を持つので、replace の destroy は別の region の BPA を off にする（同 #50838）。apply を走らせ直さず、
// 次の順で取り込み直す。
//
//	ci-prepare -mode local（workload root）・local-tree・ci-init の後に、
//	local-bpa-check は aws だけを起動し、region ごとに設定が bpaMode で update-complete であることを読み取りで確かめる。
//	local-bpa-import は terraform だけを起動し、region ごとに state に在れば外して、`<region>@<region>` で import する。
//	local-bpa-show は terraform だけを起動し、取り込んだ state の id・region・mode が region と bpaMode であることを確かめる。
//
// どの段が落ちても make はそこで止まる。

const (
	stageBPACheck  = "bpa-check"
	stageBPAImport = "bpa-import"

	stepBPADescribe  = "ec2-describe-vpc-block-public-access-options"
	stepBPAStateList = "terraform-state-list"
	stepBPAStateRm   = "terraform-state-rm"
	stepBPAImport    = "terraform-import"
	stepBPAShow      = "terraform-show-state"

	// bpaAddressFormat は、account-baseline を呼ぶ env の workload root での、VPC BPA の resource の address。module と
	// resource の名前の正本は env/<env>/main.tf・usecases/account-baseline/main.tf・internal/regional-controls/main.tf。
	bpaAddressFormat = `module.account_baseline.module.regional_controls.aws_vpc_block_public_access_options.this["%s"]`
	// bpaMode は、internal/regional-controls が宣言する internet_gateway_block_mode。
	bpaMode = "block-bidirectional"
	// bpaComplete は、AWS 側の設定の反映が終わった状態。
	bpaComplete = "update-complete"
)

// bpaEnvs は、local.mk が local-bpa-reimport-<env> を持つ env。 v1.0.0 で削除: #141
var bpaEnvs = []string{"admin", "security", "log-archive"}

var (
	// bpaSummary と bpaDetail は、provider の waiter が default-state を見て create を失敗にした診断の summary と detail。
	bpaSummary = regexp.MustCompile(`^waiting for VPC Block Public Access Options \(([a-z]{2}(?:-[a-z]+)+-[0-9])\) create$`)
	bpaDetail  = regexp.MustCompile(`^unexpected state 'default-state', wanted target 'update-complete'`)

	errBPARegions   = xerrors.New("❌ REGIONS は、取り込み直す region をカンマでつないだものです（例: us-east-1,us-west-2）")
	errBPANotReady  = xerrors.New("❌ AWS 側の VPC Block Public Access が、宣言の mode で update-complete になっていません。反映を待ってからやり直してください")
	errBPAAWS       = xerrors.New("❌ VPC Block Public Access の設定を AWS から読めません")
	errBPATerraform = xerrors.New("❌ terraform の state の操作が失敗しました")
	errBPAState     = xerrors.New("❌ 取り込んだ state が、region と宣言の mode を持っていません")
	errBPAShow      = xerrors.New("❌ terraform show -json の state を読めません")
)

// bpaRegions は、カンマでつないだ region の並びを返します。空・形の誤り・重複は失敗にします。 v1.0.0 で削除: #141
func bpaRegions(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errBPARegions
	}
	var regions []string
	for r := range strings.SplitSeq(raw, ",") {
		if !regionPattern.MatchString(r) {
			return nil, xerrors.Wrapf(errBPARegions, "%q", r)
		}
		if slices.Contains(regions, r) {
			return nil, xerrors.Wrapf(errBPARegions, "%s が2回あります", r)
		}
		regions = append(regions, r)
	}

	return regions, nil
}

// bpaAddress は、region の VPC BPA の resource の address です。 v1.0.0 で削除: #141
func bpaAddress(region string) string {
	return fmt.Sprintf(bpaAddressFormat, region)
}

// bpaReady は、`aws ec2 describe-vpc-block-public-access-options --output json` の応答が、account と region の設定で、
// mode が bpaMode、状態が update-complete であることです。 v1.0.0 で削除: #141
func bpaReady(raw []byte, account, region string) error {
	var out struct {
		Options *struct {
			AwsAccountID string `json:"AwsAccountId"`
			AwsRegion    string `json:"AwsRegion"`
			State        string `json:"State"`
			Mode         string `json:"InternetGatewayBlockMode"`
		} `json:"VpcBlockPublicAccessOptions"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Options == nil {
		return xerrors.Wrapf(errBPAAWS, "%s の応答を読めません", region)
	}
	o := out.Options
	if o.AwsAccountID != account || o.AwsRegion != region {
		return xerrors.Wrapf(errBPAAWS, "%s の応答が、別のアカウントか region の設定です", region)
	}
	if o.Mode != bpaMode || o.State != bpaComplete {
		return xerrors.Wrapf(errBPANotReady, "%s: mode %s、状態 %s", region, o.Mode, o.State)
	}

	return nil
}

// bpaCLIArgs は、TF_CLI_ARGS_<サブコマンド> に渡す値です。terraform は値を shell の語の規則で分けるので、それぞれを
// 単引用符で囲み、address の二重引用符を残す。値は bpaAddress と形を確かめた region から組み、単引用符を含まない。
// v1.0.0 で削除: #141
func bpaCLIArgs(values ...string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = "'" + v + "'"
	}

	return strings.Join(quoted, " ")
}

// bpaTerraform は、root で terraform の段を起動して stdout を返します。stderr は人の端末へ出します。extra は環境に
// 足す値（TF_CLI_ARGS_<サブコマンド>）。 v1.0.0 で削除: #141
func bpaTerraform(d deps, s ciState, step string, extra ...string) ([]byte, error) {
	var out bytes.Buffer
	cmd := d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, append([]string{"AWS_REGION=" + s.Region}, extra...)...), step)
	cmd.Stdout, cmd.Stderr = &out, d.stderr
	code, err := toolrun.Exec(cmd)
	if err != nil {
		return nil, xerrors.Wrap(err, step)
	}
	if code != 0 {
		return nil, xerrors.Wrapf(errBPATerraform, "%s: exit status %d", step, code)
	}

	return out.Bytes(), nil
}

// bpaShown は、`terraform show -json` の state の resource のうち読む欄です。 v1.0.0 で削除: #141
type bpaShown struct {
	Values  map[string]any `json:"values"`
	Tainted bool           `json:"tainted"`
}

// bpaShowValues は、`terraform show -json` の state から、address ごとの resource を返します。 v1.0.0 で削除: #141
func bpaShowValues(raw []byte) (map[string]bpaShown, error) {
	type module struct {
		Resources []struct {
			Address string `json:"address"`
			bpaShown
		} `json:"resources"`
		ChildModules []json.RawMessage `json:"child_modules"`
	}
	var show struct {
		Values *struct {
			RootModule json.RawMessage `json:"root_module"`
		} `json:"values"`
	}
	if err := json.Unmarshal(raw, &show); err != nil || show.Values == nil {
		return nil, errBPAShow
	}
	values := map[string]bpaShown{}
	pending := []json.RawMessage{show.Values.RootModule}
	for len(pending) > 0 {
		var m module
		if err := json.Unmarshal(pending[0], &m); err != nil {
			return nil, xerrors.Wrap(errBPAShow, "module")
		}
		pending = append(pending[1:], m.ChildModules...)
		for _, r := range m.Resources {
			values[r.Address] = r.bpaShown
		}
	}

	return values, nil
}

// localBPACheckStep は local-bpa-check です。ci-prepare -mode local・local-tree・ci-init の後に、前の試みの印を外して
// から、REGIONS のそれぞれで AWS 側の設定が bpaMode で update-complete であることを読み取りで確かめ、region を state に
// 残します。1つでも違えば、state に触る前に止めます。 v1.0.0 で削除: #141
func localBPACheckStep(args []string, d deps, stdout io.Writer) (string, error) {
	var raw string
	statePath, err := ciStepArgs("local-bpa-check", args, d, func(fs *flag.FlagSet) {
		fs.StringVar(&raw, "regions", "", "")
	})
	if err != nil {
		return "", err
	}
	regions, err := bpaRegions(raw)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := localReady(s, stagePrepare, stageTree, stageInit); err != nil {
		return "", err
	}
	s.Done = slices.DeleteFunc(s.Done, func(stage string) bool { return stage == stageBPACheck || stage == stageBPAImport })
	s.BPARegions = nil
	if err := s.save(statePath); err != nil {
		return "", err
	}
	work, cleanup, err := workdir.Temp("", "tf-local-bpa-")
	if err != nil {
		return "", xerrors.Wrap(err, "作業ディレクトリ")
	}
	defer cleanup()
	for _, r := range regions {
		out, err := runTool(d.tool, work, localEnv(d.environ, s.Profile, "AWS_REGION="+r), stepBPADescribe, d.stderr)
		if err != nil {
			return "", xerrors.Join(errBPAAWS, err)
		}
		if err := bpaReady(out, s.Account, r); err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s・%s\n", r, bpaMode, bpaComplete); err != nil {
			return "", err
		}
	}
	s.BPARegions = regions
	s.done(stageBPACheck)

	return "✅ AWS 側の設定は宣言のとおりです。state だけを取り込み直します", s.save(statePath)
}

// localBPAImportStep は local-bpa-import です。local-bpa-check が残した region のそれぞれで、resource が state に在れば
// 外し、`<region>@<region>` で import します。途中で落ちても、やり直せば state に無い region は import だけをします。
// v1.0.0 で削除: #141
func localBPAImportStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("local-bpa-import", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := localReady(s, stageInit, stageBPACheck); err != nil {
		return "", err
	}
	if len(s.BPARegions) == 0 {
		return "", xerrors.Wrap(errLocalNotReady, "local-bpa-check が region を残していません")
	}
	s.Done = slices.DeleteFunc(s.Done, func(stage string) bool { return stage == stageBPAImport })
	if err := s.save(statePath); err != nil {
		return "", err
	}
	for _, r := range s.BPARegions {
		addr := bpaAddress(r)
		// address で絞った state list は、無い address で失敗するので、すべてを引いて探す。
		listed, err := bpaTerraform(d, s, stepBPAStateList)
		if err != nil {
			return "", err
		}
		if slices.Contains(strings.Split(strings.TrimSpace(string(listed)), "\n"), addr) {
			if _, err := bpaTerraform(d, s, stepBPAStateRm, "TF_CLI_ARGS_state_rm="+bpaCLIArgs(addr)); err != nil {
				return "", err
			}
		}
		if _, err := bpaTerraform(d, s, stepBPAImport, "TF_CLI_ARGS_import=-input=false -no-color "+bpaCLIArgs(addr, r+"@"+r)); err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(stdout, "%s: 取り込み直しました\n", r); err != nil {
			return "", err
		}
	}
	s.done(stageBPAImport)

	return "✅ state を取り込み直しました", s.save(statePath)
}

// localBPAShowStep は local-bpa-show です。local-bpa-import の後の state で、region のそれぞれの resource の id と
// region と aws_region がその region で、internet_gateway_block_mode が bpaMode であることを確かめます。 v1.0.0 で削除: #141
func localBPAShowStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("local-bpa-show", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := localReady(s, stageBPACheck, stageBPAImport); err != nil {
		return "", err
	}
	if len(s.BPARegions) == 0 {
		return "", xerrors.Wrap(errLocalNotReady, "local-bpa-check が region を残していません")
	}
	raw, err := bpaTerraform(d, s, stepBPAShow)
	if err != nil {
		return "", err
	}
	values, err := bpaShowValues(raw)
	if err != nil {
		return "", err
	}
	for _, r := range s.BPARegions {
		shown, ok := values[bpaAddress(r)]
		if !ok {
			return "", xerrors.Wrapf(errBPAState, "%s が state にありません", r)
		}
		if shown.Tainted {
			return "", xerrors.Wrapf(errBPAState, "%s が taint されたままです", r)
		}
		v := shown.Values
		if v["id"] != r || v["region"] != r || v["aws_region"] != r || v["internet_gateway_block_mode"] != bpaMode {
			return "", xerrors.Wrapf(errBPAState, "%s: id %v、region %v、aws_region %v、mode %v", r, v["id"], v["region"], v["aws_region"], v["internet_gateway_block_mode"])
		}
		if _, err := fmt.Fprintf(stdout, "%s: id・region %s、mode %s\n", r, r, bpaMode); err != nil {
			return "", err
		}
	}

	return "✅ 取り込んだ state は region と宣言の mode を持っています。local-plan-<env>-workload で No changes を確かめてください", nil
}

// bpaDefaultState は、error の診断が、provider の waiter が default-state を見て VPC BPA の create を失敗にしたもの
// （bpaSummary・bpaDetail）であれば、その region を返します。 v1.0.0 で削除: #141
func bpaDefaultState(diag streamDiagnostic) (string, bool) {
	if !strings.Contains(diag.Address, ".aws_vpc_block_public_access_options.") || !bpaDetail.MatchString(diag.Detail) {
		return "", false
	}
	m := bpaSummary.FindStringSubmatch(diag.Summary)
	if m == nil || !publicdiag.IsRegion(m[1]) {
		return "", false
	}

	return m[1], true
}

// bpaRecovery は、apply の stream に bpaDefaultState の診断があれば、env の回復の入口を名指す1行を返します。
// v1.0.0 で削除: #141
func bpaRecovery(d streamDiag, env string) []string {
	if len(d.BPARegions) == 0 {
		return nil
	}
	regions := strings.Join(slices.Compact(slices.Sorted(slices.Values(d.BPARegions))), ",")
	if env == "sandbox" {
		return []string{fmt.Sprintf("回復: apply を走らせ直さない。sandbox は region %s の BPA を、許可の宣言を足した Pull Request の apply で"+
			"置き換える（docs/setup/account-baseline.md 3.4）", regions)}
	}
	if !slices.Contains(bpaEnvs, env) {
		return []string{fmt.Sprintf("回復: apply を走らせ直さない（replace は別の region の BPA を off にする）。env %s には"+
			"取り込み直す入口が無い。region %s の state の扱いは docs/setup/account-baseline.md 3.3 を見る", env, regions)}
	}

	return []string{fmt.Sprintf("回復: apply を走らせ直さない（replace は別の region の BPA を off にする）。AWS 側が update-complete に"+
		"なってから、所有者が make local-bpa-reimport-%s REGIONS=%s で state を取り込み直す（docs/setup/account-baseline.md 3.3）",
		env, regions)}
}
