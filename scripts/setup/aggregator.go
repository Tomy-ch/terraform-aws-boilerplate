package main

import (
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfregion"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	sectoolAggregatorFile = "aggregator.tf"
	// accountBaselineFromSectool は、-usecase（usecases/security-tooling）から見た account-baseline。Config の記録を置く env と
	// リージョンは、そこの宣言が決める。
	accountBaselineFromSectool = "../account-baseline"
	// envRootsFromSectool は、-usecase（usecases/security-tooling）から見た、env の root の親。
	envRootsFromSectool = "../../env"
	sandboxEnv          = "sandbox"
	// aggregatorPageMax は、get-aggregate-discovered-resource-counts の1回の頁の上限（AWS の上限）。
	aggregatorPageMax = "1000"
	// aggregatorPagesMax は、頁をたどる回数の上限。超えたら、読めない応答とする。
	aggregatorPagesMax = 50
	groupByRegion      = "AWS_REGION"
	groupByAccount     = "ACCOUNT_ID"
	statusSucceeded    = "SUCCEEDED"
)

// aggregatorDecl は、security-tooling の Terraform から読む、aggregator と、Config が引き受ける role の名前。
type aggregatorDecl struct {
	name string
	role string
}

func readAggregatorDecl(o options) (aggregatorDecl, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, sectoolAggregatorFile))
	if err != nil {
		return aggregatorDecl{}, err
	}

	locals, _, err := evalLocals(body, []string{"config_aggregator_name", "config_aggregator_role_name"}, map[string]string{"project": o.project})
	if err != nil {
		return aggregatorDecl{}, err
	}

	d := aggregatorDecl{name: locals["config_aggregator_name"], role: locals["config_aggregator_role_name"]}
	if d.name == "" || d.role == "" {
		return aggregatorDecl{}, xerrors.Wrap(errDeclShape, "aggregator か role の名前が空です")
	}

	return d, nil
}

// aggregatorSource は、Config の記録を置く env と、そのアカウントの ID。
type aggregatorSource struct {
	env string
	id  string
}

// expectedAggregation は、集まるはずのアカウントとリージョン。観測とは別に、宣言から導く: アカウントは、account-baseline の
// variable "env" が許す env のうち、Config の記録を置く env。その ID は、対応表 ids から引く。リージョンは、その記録を置く
// partition のリージョンの集合で、使うリージョンは各 env の root の provider のリージョンから組む。対応表が、記録を置く env の ID を持たないか、宣言に無い env を持つか、2つの env が同じ ID に解ければ errAWSResponse
// （対応表から env が落ちたことを、集まっていないことと取り違えない）。期待が空か、env によってリージョンの集合が違うか、env の root の provider のリージョンを読めなければ errDeclShape。
func expectedAggregation(o options, ids map[string]string, partition string) ([]aggregatorSource, []string, error) {
	ab := o
	ab.usecase = path.Join(o.usecase, accountBaselineFromSectool)

	// 対応表の key は、宣言に無い文字列でも在りうるので、error に出さない。
	owned := map[string]bool{}

	for _, id := range ids {
		if owned[id] {
			return nil, nil, xerrors.Wrap(errAWSResponse, "アカウントの ID の対応表で、2つの env が同じアカウントに解けます")
		}

		owned[id] = true
	}

	variables, err := parseFile(ab.readFile, path.Join(ab.usecase, abVariablesFile))
	if err != nil {
		return nil, nil, err
	}

	envs, err := allowedEnvs(variables)
	if err != nil {
		return nil, nil, err
	}

	// 対応表が、宣言に無い key を持つなら、env と ID の対応がずれているかもしれない。key も値も出さずに止める。
	for env := range ids {
		if !slices.Contains(envs, env) {
			return nil, nil, xerrors.Wrap(errAWSResponse, "アカウントの ID の対応表に、account-baseline の宣言に無い env が在ります")
		}
	}

	var (
		sources []aggregatorSource
		regions []string
	)

	for _, env := range slices.Sorted(slices.Values(envs)) {
		ab.env = env

		// 記録を置かない env（sandbox）の root は読まない。
		placed, _, _, err := readConfigPlacement(ab)
		if err != nil {
			return nil, nil, err
		}

		if !placed {
			continue
		}

		// 使うリージョンは、その env の root の provider のリージョンから組む（repository-wide/ADR-0209 決定8）。
		if ab.region, err = envProviderRegion(o, env); err != nil {
			return nil, nil, err
		}

		shape, err := readConfigShape(ab)
		if err != nil {
			return nil, nil, err
		}

		got := slices.Sorted(slices.Values(shape.regions[partition]))
		if len(got) == 0 {
			return nil, nil, xerrors.Wrap(errDeclShape, "account-baseline の、partition "+partition+" のリージョンの集合が空です")
		}

		if regions != nil && !slices.Equal(regions, got) {
			return nil, nil, xerrors.Wrap(errDeclShape, "account-baseline の Config のリージョンの集合が、env によって違います")
		}

		id, found := ids[env]
		if !found {
			return nil, nil, xerrors.Wrap(errAWSResponse, "Config の記録を置く env "+env+" が、アカウントの ID の対応表にありません")
		}

		regions = got
		sources = append(sources, aggregatorSource{env: env, id: id})
	}

	if len(sources) == 0 {
		return nil, nil, xerrors.Wrap(errDeclShape, "account-baseline の宣言に、Config の記録を置く env が1つもありません")
	}

	return sources, regions, nil
}

// envProviderRegion は、env の root の providers.tf の provider のリージョン。読めないか、1つに決まらなければ errDeclShape。
func envProviderRegion(o options, env string) (string, error) {
	name := path.Join(o.usecase, envRootsFromSectool, env, "providers.tf")

	src, err := o.readFile(name)
	if err != nil {
		return "", xerrors.Join(errDeclShape, err)
	}

	region, err := tfregion.Providers(string(src))
	if err != nil {
		return "", xerrors.Join(errDeclShape, xerrors.Wrap(err, name))
	}

	return region, nil
}

type aggregatorOrgSource struct {
	AllAwsRegions bool     `json:"AllAwsRegions"`
	AwsRegions    []string `json:"AwsRegions"`
	RoleArn       string   `json:"RoleArn"`
}

type configAggregator struct {
	Name     string               `json:"ConfigurationAggregatorName"`
	Accounts []map[string]any     `json:"AccountAggregationSources"`
	Org      *aggregatorOrgSource `json:"OrganizationAggregationSource"`
}

// checkAggregatorShape は、宣言の名前の aggregator がちょうど1つ在り、組織の source がすべてのリージョンを集め、宣言の role を
// 渡していることを確かめる。ちょうど1つでなければ、後の確かめに進めない（false）。
func checkAggregatorShape(c *client, d aggregatorDecl, roleARN string, r *report, w io.Writer) (bool, error) {
	var resp struct {
		Aggregators *[]configAggregator `json:"ConfigurationAggregators"`
		Next        string              `json:"NextToken"`
	}

	if err := c.read(&resp, "configservice", "describe-configuration-aggregators"); err != nil {
		return false, quietAWS("configservice describe-configuration-aggregators", err)
	}

	if resp.Aggregators == nil {
		return false, xerrors.Wrap(errAWSResponse, "configservice describe-configuration-aggregators: aggregator の一覧がありません")
	}

	// aws は頁をたどって1つの応答にまとめる。続きの token が残る応答は、一覧の全部ではない。
	if resp.Next != "" {
		return false, xerrors.Wrap(errAWSResponse, "configservice describe-configuration-aggregators: 一覧の続きが残っています")
	}

	var named []configAggregator

	for _, a := range *resp.Aggregators {
		if a.Name == "" {
			return false, xerrors.Wrap(errAWSResponse, "configservice describe-configuration-aggregators: 名前の欠けた aggregator があります")
		}

		if a.Name == d.name {
			named = append(named, a)
		}
	}

	r.check(len(named) == 1, fmt.Sprintf("aggregator %s がちょうど1つ在る（%d 件）", d.name, len(named)))
	r.check(len(*resp.Aggregators) == len(named), fmt.Sprintf("この region に、ほかの aggregator が無い（ほかに %d 件）", len(*resp.Aggregators)-len(named)))

	if len(named) != 1 {
		return false, nil
	}

	a := named[0]
	r.check(a.Org != nil && a.Org.AllAwsRegions && len(a.Org.AwsRegions) == 0 && len(a.Accounts) == 0, "source が組織の1つで、すべてのリージョンを集める（リージョンの列挙と、アカウントの source が無い）")
	r.check(a.Org != nil && a.Org.RoleArn == roleARN, "Config に渡している role が、このアカウントの "+d.role)

	fmt.Fprintln(w, "  aggregator は、この region（"+c.region+"）の1つだけを見ています")

	return true, nil
}

type sourceStatus struct {
	Type      string `json:"SourceType"`
	Region    string `json:"AwsRegion"`
	Status    string `json:"LastUpdateStatus"`
	ErrorCode string `json:"LastErrorCode"`
}

// checkAggregatorStatus は、source の状態の行が1つ以上在り、どの行も SUCCEEDED であることを確かめる。行の数と粒度（組織に1つか、
// リージョンごとか）は AWS が決め、文書に無いので、数を決め打ちにしない。成功でない行は、リージョンと状態と error code を出す
// （SourceId は、アカウントか組織の ID なので出さない）。
func checkAggregatorStatus(c *client, d aggregatorDecl, r *report, w io.Writer) error {
	var resp struct {
		Rows *[]sourceStatus `json:"AggregatedSourceStatusList"`
		Next string          `json:"NextToken"`
	}

	const operation = "configservice describe-configuration-aggregator-sources-status"

	if err := c.read(&resp, "configservice", "describe-configuration-aggregator-sources-status", "--configuration-aggregator-name", d.name); err != nil {
		return quietAWS(operation, err)
	}

	if resp.Rows == nil {
		return xerrors.Wrap(errAWSResponse, operation+": source の状態の一覧がありません")
	}

	if resp.Next != "" {
		return xerrors.Wrap(errAWSResponse, operation+": 一覧の続きが残っています")
	}

	rows := *resp.Rows
	counts := map[string]int{}
	types := map[string]int{}

	for _, s := range rows {
		if s.Status == "" {
			return xerrors.Wrap(errAWSResponse, operation+": 状態の欠けた行があります")
		}

		counts[s.Status]++
		types[s.Type]++
	}

	r.check(len(rows) > 0, fmt.Sprintf("source の状態の行が在る（%d 行）", len(rows)))

	if len(rows) == 0 {
		return nil
	}

	r.check(counts[statusSucceeded] == len(rows), "source の状態が、どの行も SUCCEEDED（"+tally(counts)+"）")
	fmt.Fprintln(w, "  source の種類ごとの行の数: "+tally(types))

	for _, s := range rows {
		if s.Status != statusSucceeded {
			fmt.Fprintf(w, "  %s: %s %s\n", shown(regionName, s.Region), shown(statusWord, s.Status), shown(statusWord, s.ErrorCode))
		}
	}

	return nil
}

var (
	// statusWord は、状態・種類・error code として出してよい値の形（英字と下線だけ）。ID の形の値を出さない。
	statusWord = regexp.MustCompile(`^[A-Za-z_]{1,64}$`)
	regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
)

// shown は、値が形 re に合えばそのまま、合わなければ値を出さずに印を返す。AWS の応答の文字列を、そのまま出さない。
func shown(re *regexp.Regexp, v string) string {
	switch {
	case v == "":
		return "(空)"
	case re.MatchString(v):
		return v
	default:
		return "(出さない値)"
	}
}

// tally は、数の表を key の順に "<key> <数>" で並べる。形が statusWord でない key は、まとめて印で数える。
func tally(m map[string]int) string {
	shownCounts := map[string]int{}
	for k, n := range m {
		shownCounts[shown(statusWord, k)] += n
	}

	parts := make([]string, 0, len(shownCounts))

	for _, k := range slices.Sorted(maps.Keys(shownCounts)) {
		parts = append(parts, k+" "+strconv.Itoa(shownCounts[k]))
	}

	return strings.Join(parts, "、")
}

type resourceCount struct {
	Group string `json:"GroupName"`
	Count *int64 `json:"ResourceCount"`
}

// aggregateCounts は、aggregator が持つ resource の数を、key（AWS_REGION か ACCOUNT_ID）ごとに返す。account が空でなければ、
// そのアカウントに限る。この操作は aws が頁をたどらないので、NextToken を自分でたどる。応答の GroupByKey が渡した key で
// なければ、まとめられていない応答なので読めない応答とする。
func aggregateCounts(c *client, name, key, account string) (map[string]int64, error) {
	const operation = "configservice get-aggregate-discovered-resource-counts"

	args := []string{"configservice", "get-aggregate-discovered-resource-counts", "--configuration-aggregator-name", name, "--group-by-key", key, "--limit", aggregatorPageMax}
	if account != "" {
		args = append(args, "--filters", "AccountId="+account)
	}

	out := map[string]int64{}
	token := ""
	seen := map[string]bool{}

	for range aggregatorPagesMax {
		page := args
		if token != "" {
			page = append(slices.Clone(args), "--next-token", token)
		}

		var resp struct {
			Key    string           `json:"GroupByKey"`
			Groups *[]resourceCount `json:"GroupedResourceCounts"`
			Next   string           `json:"NextToken"`
		}

		if err := c.read(&resp, page...); err != nil {
			return nil, quietAWS(operation, err)
		}

		if resp.Key != key || resp.Groups == nil {
			return nil, xerrors.Wrap(errAWSResponse, operation+": "+key+" ごとの数の一覧がありません")
		}

		for _, g := range *resp.Groups {
			if g.Group == "" || g.Count == nil || *g.Count < 0 {
				return nil, xerrors.Wrap(errAWSResponse, operation+": 名前か数の欠けた行があります")
			}

			if _, dup := out[g.Group]; dup {
				return nil, xerrors.Wrap(errAWSResponse, operation+": 同じ名前の行が2つあります")
			}

			out[g.Group] = *g.Count
		}

		if resp.Next == "" {
			return out, nil
		}

		if seen[resp.Next] {
			return nil, xerrors.Wrap(errAWSResponse, operation+": 同じ NextToken が繰り返されました")
		}

		seen[resp.Next] = true
		token = resp.Next
	}

	return nil, xerrors.Wrap(errAWSResponse, operation+": 頁が多すぎます")
}

// checkAggregatorCoverage は、集まったデータの範囲を、宣言から導いた期待と比べる。
//   - 期待のアカウント（env）ごとに、resource が1件以上集まっていること（❌ にする）。
//   - 期待のアカウント × リージョンの組のうち、resource が集まっている組の数（行として出すだけ。resource が0件のリージョンは
//     行が返らないので、組が欠けていることは、集まっていないことの証明にならない）。
//   - 期待の外のアカウントのデータが無いこと。sandbox（recorder を置かない。検証の一時の recorder が在りうる）は、行として出すだけ。
func checkAggregatorCoverage(c *client, d aggregatorDecl, sources []aggregatorSource, regions []string, ids map[string]string, r *report, w io.Writer) error {
	pairs, total := 0, len(sources)*len(regions)
	seen := map[string]bool{}

	for _, src := range sources {
		counts, err := aggregateCounts(c, d.name, groupByRegion, src.id)
		if err != nil {
			return err
		}

		var (
			resources int64
			got       int
			outside   int
		)

		for region, n := range counts {
			if n == 0 {
				continue
			}

			resources += n

			if slices.Contains(regions, region) {
				got++
			} else {
				outside++
			}
		}

		pairs += got
		seen[src.id] = resources > 0

		r.check(resources > 0, fmt.Sprintf("%s: データが集まっている（resource %d 件、宣言のリージョン %d/%d）", src.env, resources, got, len(regions)))

		if outside > 0 {
			fmt.Fprintf(w, "  %s: 宣言の外のリージョンのデータが %d リージョンに在ります\n", src.env, outside)
		}
	}

	fmt.Fprintf(w, "  アカウント × リージョンの組のうち、resource が集まっている組: %d/%d（数が正の組だけを数えます。欠けた組は合否に使いません）\n", pairs, total)

	accounts, err := aggregateCounts(c, d.name, groupByAccount, "")
	if err != nil {
		return err
	}

	expected := map[string]bool{}
	for _, src := range sources {
		expected[src.id] = true
	}

	unknown := 0

	for id, n := range accounts {
		switch {
		case n == 0 || expected[id]:
		case id == ids[sandboxEnv]:
			fmt.Fprintf(w, "  %s: recorder を置かない env のデータが在ります（resource %d 件。由来は、この確認では判定しません）\n", sandboxEnv, n)
		default:
			unknown++
		}
	}

	// 2つの読み取りは、同じ aggregator の同じ時点を見ているはずである。アカウントごとの数に、リージョンごとの数で
	// データが在ったアカウントが現れなければ、範囲を確かめられていない。
	missing := 0

	for _, src := range sources {
		if seen[src.id] && accounts[src.id] == 0 {
			missing++
		}
	}

	r.check(missing == 0, fmt.Sprintf("アカウントごとの数にも、データの在る宣言のアカウントが現れる（現れない %d アカウント）", missing))
	r.check(unknown == 0, fmt.Sprintf("宣言の外のアカウントのデータが無い（%d アカウント）", unknown))

	return nil
}

// checkAggregator は、Config の組織の aggregator の確認（読み取りだけ）。資格情報が ACTIVE の <project>-security のもので
// あることを確かめてから、aggregator の構成・source の状態・集まったデータの範囲を読む。アカウントの ID は出さない。
func checkAggregator(o options, c *client, w io.Writer) error {
	d, err := readAggregatorDecl(o)
	if err != nil {
		return err
	}

	// アカウントの ID の対応表の parameter の ARN と、Config に渡す role の ARN は、資格情報の partition とアカウントから組む。
	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	partition := caller.partition

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	org, err := readOrgIdentity(c)
	if err != nil {
		return err
	}

	ids, err := readAccountIDs(c, partition, o.project, org.management)
	if err != nil {
		return err
	}

	sources, regions, err := expectedAggregation(o, ids, partition)
	if err != nil {
		return err
	}

	r := newReport(w, "Config の組織の aggregator（region "+c.region+"）")

	one, err := checkAggregatorShape(c, d, "arn:"+partition+":iam::"+caller.account+":role/"+d.role, r, w)
	if err != nil {
		return err
	}

	if !one {
		return r.result()
	}

	if err := checkAggregatorStatus(c, d, r, w); err != nil {
		return err
	}

	if err := checkAggregatorCoverage(c, d, sources, regions, ids, r, w); err != nil {
		return err
	}

	return r.result()
}
