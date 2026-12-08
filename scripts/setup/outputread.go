package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfoutput"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// accessFile は、-usecase（usecases/organization-baseline）の中で、permission set の一覧と名前の式を持つファイル。
	accessFile            = "internal/access/main.tf"
	permissionSetsLocal   = "permission_sets"
	permissionSetResource = "aws_ssoadmin_permission_set"
	// readerSet は、全文の読み手の permission set の、一覧の key（ADR-0602 決定13、state-backend/ADR-0201 決定10）。
	// readOnlySet・organizationAdminSet は、全文を読めないことを確かめる相手。organization_admin は管理アカウントに
	// だけ割り当てる。
	readerSet            = "terraform_plan"
	readOnlySet          = "read_only"
	organizationAdminSet = "organization_admin"

	rootMainFile       = "main.tf"
	rootBackendFile    = "backend.tf"
	stateBackendModule = "state_backend"
	outputKeyModule    = "output_kms"
	identityKeyLocal   = "identity_state_key"
	// ssoRolePrefix は、IAM Identity Center が permission set から作る role の名前の頭。後ろは permission set の名前と、
	// `_` に続く接尾辞。
	ssoRolePrefix = "AWSReservedSSO_"
	sha256Bytes   = 32
)

// outputTarget は、CI の入口の1つが全文を置く先。root は、その入口の root の種類。
type outputTarget struct {
	label      string
	bucketKind string
	prefix     string
	root       cientry.Root
}

// outputReadDecl は、宣言から読む、全文の読み手の確認が守るべき形。reader・readOnly・orgAdmin は permission set の
// 名前、keyAlias は出力の鍵の alias、stateKey は identity root の state の key。
type outputReadDecl struct {
	reader   string
	readOnly string
	orgAdmin string
	keyAlias string
	stateKey string
	targets  []outputTarget
}

// singleModule は、body の module name の block。ちょうど1つでなければ errDeclShape。
func singleModule(body *hclsyntax.Body, name string) (*hclsyntax.Block, error) {
	var found []*hclsyntax.Block

	for _, b := range body.Blocks {
		if b.Type == "module" && len(b.Labels) == 1 && b.Labels[0] == name {
			found = append(found, b)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "module %q が %d 件", name, len(found))
	}

	return found[0], nil
}

// permissionSetNames は、-usecase の permission set の一覧の key から、名前（resource の name の式を、その key で
// 評価したもの）への対応。
func permissionSetNames(o options) (map[string]string, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, accessFile))
	if err != nil {
		return nil, err
	}

	sets, err := singleLocal(body, permissionSetsLocal)
	if err != nil {
		return nil, err
	}

	obj, ok := sets.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "locals の "+permissionSetsLocal+" が、項目を持つ object の式ではありません")
	}

	res, err := singleResource(body, permissionSetResource)
	if err != nil {
		return nil, err
	}

	name, ok := res.Body.Attributes["name"]
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, permissionSetResource+" に name がありません")
	}

	out := map[string]string{}

	for _, item := range obj.Items {
		k, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || k.Type() != cty.String || !k.IsKnown() || k.IsNull() || k.AsString() == "" {
			return nil, xerrors.Wrap(errDeclShape, "locals の "+permissionSetsLocal+" の key が字面の文字列ではありません")
		}

		if _, dup := out[k.AsString()]; dup {
			return nil, xerrors.Wrap(errDeclShape, "locals の "+permissionSetsLocal+" の key が重なっています")
		}

		ctx := &hcl.EvalContext{
			Variables: map[string]cty.Value{
				"var":  cty.ObjectVal(map[string]cty.Value{"project": cty.StringVal(o.project)}),
				"each": cty.ObjectVal(map[string]cty.Value{"key": k}),
			},
			Functions: map[string]function.Function{"replace": stdlib.ReplaceFunc},
		}

		v, d := name.Expr.Value(ctx)
		if d.HasErrors() || v.Type() != cty.String || !v.IsKnown() || v.IsNull() || v.AsString() == "" {
			return nil, xerrors.Wrap(errDeclShape, permissionSetResource+" の name が、var.project と each.key だけを使う文字列の式ではありません")
		}

		out[k.AsString()] = v.AsString()
	}

	return out, nil
}

// outputTargets は、ci.mk の入口のうち、env の root の全文を置くものの置く先。1つも無ければ errDeclShape
// （確認が対象を持たない）。
func outputTargets(o options) ([]outputTarget, error) {
	src, err := o.readFile(cientry.Makefile)
	if err != nil {
		return nil, xerrors.Join(errHCL, xerrors.Wrap(err, cientry.Makefile))
	}

	entries, err := cientry.Parse(string(src))
	if err != nil {
		return nil, xerrors.Join(errDeclShape, err)
	}

	var out []outputTarget

	for _, e := range entries {
		if e.Env != o.env || e.Kind.Usecase() {
			continue
		}

		loc, ok := tfoutput.LocationOf(e.Kind.Name, e.Root)
		if !ok {
			continue
		}

		out = append(out, outputTarget{
			label:      fmt.Sprintf("%s の %s root の全文（%s）", e.Kind.Name, e.Root, loc.Prefix),
			bucketKind: loc.BucketKind,
			prefix:     loc.Prefix,
			root:       e.Root,
		})
	}

	if len(out) == 0 {
		return nil, xerrors.Wrapf(errDeclShape, "%s に、env %s の root の全文を置く入口がありません", cientry.Makefile, o.env)
	}

	return out, nil
}

// readOutputReadDecl は、permission set の名前（-usecase）、env の identity root の module state_backend の読み手と
// その source の鍵の名前と state の key、ci.mk の入口から、確認が守るべき形を読む。
func readOutputReadDecl(o options) (outputReadDecl, error) {
	if !cientry.ValidEnv(o.env) {
		return outputReadDecl{}, xerrors.Wrap(errEnvName, "-env")
	}

	sets, err := permissionSetNames(o)
	if err != nil {
		return outputReadDecl{}, err
	}

	d := outputReadDecl{reader: sets[readerSet], readOnly: sets[readOnlySet], orgAdmin: sets[organizationAdminSet]}
	if d.reader == "" || d.readOnly == "" || d.orgAdmin == "" {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "locals の "+permissionSetsLocal+" に "+readerSet+"・"+readOnlySet+"・"+organizationAdminSet+" のどれかがありません")
	}

	rootDir := cientry.RootIdentity.Dir(o.env)

	root, err := parseFile(o.readFile, path.Join(rootDir, rootMainFile))
	if err != nil {
		return outputReadDecl{}, err
	}

	mod, err := singleModule(root, stateBackendModule)
	if err != nil {
		return outputReadDecl{}, err
	}

	values := map[string]string{}

	for _, name := range []string{"project", "env", "output_reader_permission_set_name", "source"} {
		if values[name], err = literalString(mod.Body.Attributes[name]); err != nil {
			return outputReadDecl{}, err
		}
	}

	if values["project"] != o.project || values["env"] != o.env {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "module "+stateBackendModule+" の project か env が、-project・-env と違います")
	}

	if d.reader == d.readOnly || d.reader == d.orgAdmin || d.readOnly == d.orgAdmin {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "permission set "+readerSet+"・"+readOnlySet+"・"+organizationAdminSet+" の名前が重なっています")
	}

	if values["output_reader_permission_set_name"] != d.reader {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "output_reader_permission_set_name が、permission set "+readerSet+" の名前ではありません")
	}

	backend, err := parseFile(o.readFile, path.Join(rootDir, values["source"], rootMainFile))
	if err != nil {
		return outputReadDecl{}, err
	}

	if d.stateKey, err = localLiteral(backend, identityKeyLocal); err != nil {
		return outputReadDecl{}, err
	}

	used, err := backendKey(o, rootDir)
	if err != nil {
		return outputReadDecl{}, err
	}

	if used != d.stateKey {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "identity root の backend の key が、state-backend の "+identityKeyLocal+" と違います")
	}

	key, err := singleModule(backend, outputKeyModule)
	if err != nil {
		return outputReadDecl{}, err
	}

	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
		"var": cty.ObjectVal(map[string]cty.Value{"project": cty.StringVal(o.project), "env": cty.StringVal(o.env)}),
	}}

	name, ok := key.Body.Attributes["name"]
	if !ok {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "module "+outputKeyModule+" に name がありません")
	}

	v, diags := name.Expr.Value(ctx)
	if diags.HasErrors() || v.Type() != cty.String || !v.IsKnown() || v.IsNull() || v.AsString() == "" {
		return outputReadDecl{}, xerrors.Wrap(errDeclShape, "module "+outputKeyModule+" の name が、var.project と var.env だけを使う文字列の式ではありません")
	}

	d.keyAlias = "alias/" + v.AsString()

	if d.targets, err = outputTargets(o); err != nil {
		return outputReadDecl{}, err
	}

	return d, nil
}

// backendKey は、root の backend "s3" の key（Terraform が実際に state を置く key）。
func backendKey(o options, rootDir string) (string, error) {
	body, err := parseFile(o.readFile, path.Join(rootDir, rootBackendFile))
	if err != nil {
		return "", err
	}

	var found []*hclsyntax.Block

	for _, tf := range body.Blocks {
		if tf.Type != "terraform" {
			continue
		}

		for _, b := range tf.Body.Blocks {
			if b.Type == "backend" && len(b.Labels) == 1 && b.Labels[0] == "s3" {
				found = append(found, b)
			}
		}
	}

	if len(found) != 1 {
		return "", xerrors.Wrapf(errDeclShape, "%s の backend \"s3\" が %d 件", path.Join(rootDir, rootBackendFile), len(found))
	}

	return literalString(found[0].Body.Attributes["key"])
}

// localLiteral は、body の locals の name の、空でない字面の文字列。
func localLiteral(body *hclsyntax.Body, name string) (string, error) {
	attr, err := singleLocal(body, name)
	if err != nil {
		return "", err
	}

	return literalString(attr)
}

// ssoCaller は、IAM Identity Center の permission set の role のセッション。set は permission set の名前。
type ssoCaller struct {
	account   string
	partition string
	role      string
	set       string
}

// readSSOCaller は、c の資格情報が permission set の role のセッションであることを確かめて返す。そうでなければ
// errPrecondition。
func readSSOCaller(c *client) (ssoCaller, error) {
	var resp struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&resp, "sts", "get-caller-identity"); err != nil {
		return ssoCaller{}, quietAWS("sts get-caller-identity", err)
	}

	m := callerARN.FindStringSubmatch(resp.Arn)
	if m == nil || !accountID.MatchString(resp.Account) || m[2] != resp.Account {
		return ssoCaller{}, xerrors.Wrap(errAWSResponse, "sts get-caller-identity: アカウント ID か ARN を読めません")
	}

	p := strings.Split(m[3], "/")
	if len(p) != 3 || p[0] != "assumed-role" || p[2] == "" || !strings.HasPrefix(p[1], ssoRolePrefix) {
		return ssoCaller{}, xerrors.Wrap(errPrecondition, "資格情報が、IAM Identity Center の permission set の role のセッションではありません")
	}

	rest := strings.TrimPrefix(p[1], ssoRolePrefix)

	i := strings.LastIndex(rest, "_")
	if i <= 0 || i == len(rest)-1 {
		return ssoCaller{}, xerrors.Wrap(errPrecondition, "資格情報の role の名前から、permission set の名前を読めません")
	}

	return ssoCaller{account: resp.Account, partition: m[1], role: p[1], set: rest[:i]}, nil
}

// requireOutputReadCallers は、主の資格情報が読み手の permission set の role で、拒否の側の資格情報が、同じアカウントの
// 別々の permission set の role で、読み手を含まず、read_only を（管理アカウントでは organization_admin も）含むことを
// 確かめる。拒否の側の permission set の名前を、渡した順に返す。
func requireOutputReadCallers(o options, c *client, d outputReadDecl) (ssoCaller, []string, error) {
	reader, err := readSSOCaller(c)
	if err != nil {
		return ssoCaller{}, nil, err
	}

	if reader.set != d.reader {
		return ssoCaller{}, nil, xerrors.Wrap(errPrecondition, "PROFILE の資格情報が、全文の読み手の permission set（"+d.reader+"）の role ではありません")
	}

	var (
		sets  []string
		roles []string
	)

	for _, dc := range o.denyAWS {
		caller, err := readSSOCaller(dc)
		if err != nil {
			return ssoCaller{}, nil, err
		}

		switch {
		case caller.account != reader.account:
			return ssoCaller{}, nil, xerrors.Wrap(errPrecondition, "DENY_PROFILES の資格情報が、PROFILE と同じアカウントのものではありません")
		case caller.set == d.reader:
			return ssoCaller{}, nil, xerrors.Wrap(errPrecondition, "DENY_PROFILES に、全文の読み手の permission set の role の資格情報が在ります")
		case slices.Contains(roles, caller.role):
			return ssoCaller{}, nil, xerrors.Wrap(errPrecondition, "DENY_PROFILES に、同じ role の資格情報が2つ在ります")
		}

		sets = append(sets, caller.set)
		roles = append(roles, caller.role)
	}

	required := []string{d.readOnly}
	if o.env == managementEnv {
		required = append(required, d.orgAdmin)
	}

	for _, want := range required {
		if !slices.Contains(sets, want) {
			return ssoCaller{}, nil, xerrors.Wrap(errPrecondition, "DENY_PROFILES に、permission set "+want+" の role の資格情報がありません")
		}
	}

	return reader, sets, nil
}

// listedObject は、list-objects-v2 の Contents の1件。
type listedObject struct {
	Key          string `json:"Key"`
	LastModified string `json:"LastModified"`
}

// listOutputObjects は、bucket の prefix の下の object を、続きの頁まで読んで返す。
func listOutputObjects(c *client, bucket, prefix, owner string) ([]listedObject, error) {
	var (
		out   []listedObject
		token string
	)

	seen := map[string]bool{}

	for {
		args := []string{"s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--expected-bucket-owner", owner, "--no-paginate"}
		if token != "" {
			args = append(args, "--continuation-token", token)
		}

		var page struct {
			KeyCount    *int           `json:"KeyCount"`
			IsTruncated *bool          `json:"IsTruncated"`
			Next        string         `json:"NextContinuationToken"`
			Contents    []listedObject `json:"Contents"`
		}

		if err := c.read(&page, args...); err != nil {
			return nil, quietAWS("s3api list-objects-v2", err)
		}

		if page.KeyCount == nil || *page.KeyCount != len(page.Contents) || page.IsTruncated == nil || *page.IsTruncated != (page.Next != "") {
			return nil, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: KeyCount・Contents・IsTruncated を読めません")
		}

		for _, obj := range page.Contents {
			if !strings.HasPrefix(obj.Key, prefix) {
				return nil, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 接頭辞の外の key が在ります")
			}
		}

		out = append(out, page.Contents...)

		if page.Next == "" {
			return out, nil
		}

		if seen[page.Next] {
			return nil, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 続きの token が進みません")
		}

		seen[page.Next] = true
		token = page.Next
	}
}

// latestObject は、objs のうち、key が env の root の種類 root の全文の object の名前（lib/tfoutput の IsObjectOf）で
// 終わるものの、LastModified が最も新しい1件の key。同じ時刻なら key の大きい方。無ければ false。
func latestObject(objs []listedObject, env string, root cientry.Root) (string, bool, error) {
	var (
		key  string
		best time.Time
	)

	for _, obj := range objs {
		if !tfoutput.IsObjectOf(obj.Key, env, root) {
			continue
		}

		at, err := time.Parse(time.RFC3339Nano, obj.LastModified)
		if err != nil {
			return "", false, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: object の LastModified を読めません")
		}

		if key == "" || at.After(best) || (at.Equal(best) && obj.Key > key) {
			key, best = obj.Key, at
		}
	}

	return key, key != "", nil
}

// getObjectArgs は、object の中身を捨てて読む get-object の引数。outfile は os.DevNull で、中身を通常のファイルに
// 書かない。
func getObjectArgs(bucket, key, owner string) []string {
	return []string{"s3api", "get-object", "--bucket", bucket, "--key", key, "--expected-bucket-owner", owner, "--checksum-mode", "ENABLED", os.DevNull}
}

// getObject は、c の資格情報で object を読み、応答の JSON を返す。AccessDenied で拒まれたら denied が true。
// 拒否でも成功でもない失敗（期限切れ、網、無い key）は、読めたことにも読めないことにもならないので error。
func getObject(c *client, bucket, key, owner string) ([]byte, bool, error) {
	res, err := c.call("", getObjectArgs(bucket, key, owner)...)

	switch {
	case err == nil:
		return res.stdout, false, nil
	case xerrors.Is(err, errAWSFailed):
		fields, ok := publicdiag.CLI(res.stderr)
		if ok && slices.Contains(fields, publicdiag.Field{Name: "code", Value: "AccessDenied"}) &&
			slices.Contains(fields, publicdiag.Field{Name: "operation", Value: "GetObject"}) {
			return nil, true, nil
		}

		return nil, false, quietAWS("s3api get-object", err)
	default:
		return nil, false, err
	}
}

// outputKeyARN は、出力の鍵の ARN。鍵が Enabled でなければ空。
func outputKeyARN(c *client, alias string) (string, error) {
	var resp struct {
		Key *struct {
			Arn     string `json:"Arn"`
			Enabled *bool  `json:"Enabled"`
		} `json:"KeyMetadata"`
	}

	if err := c.read(&resp, "kms", "describe-key", "--key-id", alias); err != nil {
		return "", quietAWS("kms describe-key", err)
	}

	if resp.Key == nil || resp.Key.Arn == "" || resp.Key.Enabled == nil {
		return "", xerrors.Wrap(errAWSResponse, "kms describe-key: KeyMetadata の Arn か Enabled がありません")
	}

	if !*resp.Key.Enabled {
		return "", nil
	}

	return resp.Key.Arn, nil
}

// checkOutputTarget は、t の最新の全文について、読み手が読めて出力の鍵で暗号化されていること、拒否の側の
// permission set の role が AccessDenied で読めないことを確かめる。
func checkOutputTarget(r *report, o options, c *client, t outputTarget, reader ssoCaller, keyARN string, denySets []string) error {
	bucket := tfoutput.BucketName(o.project, o.env, t.bucketKind, reader.account, o.region)

	objs, err := listOutputObjects(c, bucket, t.prefix, reader.account)
	if err != nil {
		return err
	}

	key, found, err := latestObject(objs, o.env, t.root)
	if err != nil {
		return err
	}

	r.check(found, t.label+": object が在る（無ければ、その入口の run を待ってやり直す）")

	if !found {
		return nil
	}

	var obj struct {
		SSE      string `json:"ServerSideEncryption"`
		KeyID    string `json:"SSEKMSKeyId"`
		Checksum string `json:"ChecksumSHA256"`
		Length   *int64 `json:"ContentLength"`
	}

	body, denied, err := getObject(c, bucket, key, reader.account)
	if err != nil {
		return err
	}

	r.check(!denied, t.label+": 読み手（"+reader.set+"）が最新の全文を取り出せる")

	if denied {
		return nil
	}

	if b := bytes.TrimSpace(body); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &obj) != nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object: JSON の object ではありません")
	}

	sum, sumErr := base64.StdEncoding.DecodeString(obj.Checksum)
	r.check(obj.SSE == "aws:kms" && obj.KeyID == keyARN && sumErr == nil && len(sum) == sha256Bytes && obj.Length != nil && *obj.Length > 0,
		t.label+": 取り出した全文が出力の鍵で暗号化され、空でなく、SHA-256 を持つ")

	for i, dc := range o.denyAWS {
		_, refused, err := getObject(dc, bucket, key, reader.account)
		if err != nil {
			return err
		}

		r.check(refused, t.label+": "+denySets[i]+" は AccessDenied で読めない")
	}

	return nil
}

// checkOutputRead は、env のアカウントで、plan と apply の出力の全文を、読み手の permission set の role が読め、
// ほかの permission set の role が読めず、読み手が identity root の state を読めないことを確かめる。読み取りだけを
// 行い、全文を通常のファイルに書かない。拒んだのが Key Policy か IAM かは区別しない。
func checkOutputRead(o options, c *client, w io.Writer) error {
	d, err := readOutputReadDecl(o)
	if err != nil {
		return err
	}

	reader, denySets, err := requireOutputReadCallers(o, c, d)
	if err != nil {
		return err
	}

	keyARN, err := outputKeyARN(c, d.keyAlias)
	if err != nil {
		return err
	}

	r := newReport(w, "env "+o.env+" のアカウントの、plan と apply の出力の全文を読める主体と読めない主体の確認")
	r.check(keyARN != "", "出力の鍵が Enabled で在る")

	if keyARN == "" {
		return r.result()
	}

	for _, t := range d.targets {
		if err := checkOutputTarget(r, o, c, t, reader, keyARN, denySets); err != nil {
			return err
		}
	}

	stateBucket := tfoutput.BucketName(o.project, o.env, tfoutput.BucketState, reader.account, o.region)

	objs, err := listOutputObjects(c, stateBucket, d.stateKey, reader.account)
	if err != nil {
		return err
	}

	exists := slices.ContainsFunc(objs, func(obj listedObject) bool { return obj.Key == d.stateKey })
	r.check(exists, "identity root の state が在る")

	if exists {
		_, refused, err := getObject(c, stateBucket, d.stateKey, reader.account)
		if err != nil {
			return err
		}

		r.check(refused, "identity root の state: 読み手（"+reader.set+"）は AccessDenied で読めない")
	}

	return r.result()
}

// denyClients は、-deny-profiles の profile ごとの client。空の名前、重なり、main（make が渡した PROFILE）と同じ名前は
// errUsage。
func denyClients(aws awsFunc, region, main, profiles string) ([]*client, error) {
	var (
		out   []*client
		names []string
	)

	for name := range strings.SplitSeq(profiles, ",") {
		if name == "" || name == main || slices.Contains(names, name) {
			return nil, xerrors.Wrap(errUsage, "-deny-profiles は、PROFILE と違う、重ならない profile の名前をコンマで区切って渡します")
		}

		names = append(names, name)
		out = append(out, &client{aws: aws, region: region, profile: name})
	}

	return out, nil
}
