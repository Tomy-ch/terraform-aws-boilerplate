package main

import (
	"encoding/json"
	"reflect"
	"slices"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// retainedImages は、fixture が渡すタグ付きのイメージを残す件数。
const retainedImages = 2

// settings は、repository の設定が usecase の決めた形であることを確かめます。記録の repository の集合と応答の集合が
// ちょうど同じで、どれも tag が不変・記録の鍵で KMS の暗号化・push の時のスキャン・lifecycle の1規則・repository policy の
// 2つの Deny を持つこと。どれも読み取り。
func settings(s *replica.Stage) error {
	r, err := replicaOf(s)
	if err != nil {
		return err
	}

	if err := checkRepositories(s, r); err != nil {
		return err
	}

	for _, repo := range r.repositories {
		if err := checkLifecycle(s, r, repo); err != nil {
			return err
		}

		if err := checkRepositoryPolicy(s, r, repo); err != nil {
			return err
		}
	}

	return nil
}

// checkRepositories は、記録の repository を名指した describe-repositories が、その集合ちょうどを返し、どれも不変の tag・
// 記録の鍵の KMS の暗号化・push の時のスキャンを持つことを確かめます。
func checkRepositories(s *replica.Stage, r replicaSet) error {
	args := make([]string, 0, 7+len(r.repositories))
	args = append(args, "ecr", "describe-repositories", "--repository-names")

	for _, repo := range r.repositories {
		args = append(args, repo.name)
	}

	out, ae, err := replica.Try(s.Env.AWS, append(args, "--region", r.region, "--output", "json")...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の repository", ae, "RepositoryNotFoundException")
	}

	var body struct {
		Repositories *[]struct {
			Name       *string `json:"repositoryName"`
			Mutability *string `json:"imageTagMutability"`
			Encryption *struct {
				Type *string `json:"encryptionType"`
				Key  *string `json:"kmsKey"`
			} `json:"encryptionConfiguration"`
			Scanning *struct {
				OnPush *bool `json:"scanOnPush"`
			} `json:"imageScanningConfiguration"`
		} `json:"repositories"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.Repositories == nil {
		return xerrors.Wrap(replica.ErrResponse, "ecr describe-repositories")
	}

	var names []string

	ok := true

	for _, repo := range *body.Repositories {
		if repo.Name == nil || repo.Mutability == nil || repo.Encryption == nil || repo.Encryption.Type == nil || repo.Scanning == nil || repo.Scanning.OnPush == nil {
			return xerrors.Wrap(replica.ErrResponse, "ecr describe-repositories の repository の欄")
		}

		names = append(names, *repo.Name)
		ok = ok && *repo.Mutability == "IMMUTABLE" && *repo.Encryption.Type == "KMS" && repo.Encryption.Key != nil &&
			*repo.Encryption.Key == r.keyARN && *repo.Scanning.OnPush
	}

	want := make([]string, 0, len(r.repositories))
	for _, repo := range r.repositories {
		want = append(want, repo.name)
	}

	slices.Sort(names)
	slices.Sort(want)

	switch {
	case !slices.Equal(names, want):
		s.Report.Fail("describe-repositories が返した repository の集合が、この run の repository とちょうど同じでない")
	case !ok:
		s.Report.Fail("この run の repository に、tag の不変・記録の鍵の KMS の暗号化・push の時のスキャンのどれかを欠くものが在る")
	default:
		s.Report.OK("この run の repository は、どれも tag が不変で、記録の鍵で暗号化し、push の時にスキャンする")
	}

	return nil
}

// checkLifecycle は、repository の lifecycle policy が、タグ付きのイメージを retainedImages 件より多ければ消す1規則
// だけであることを確かめます（説明の文は見ない）。
func checkLifecycle(s *replica.Stage, r replicaSet, repo repository) error {
	out, ae, err := replica.Try(s.Env.AWS, "ecr", "get-lifecycle-policy", "--repository-name", repo.name, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の repository の lifecycle policy", ae, "LifecyclePolicyNotFoundException", "RepositoryNotFoundException")
	}

	var body struct {
		Text *string `json:"lifecyclePolicyText"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.Text == nil {
		return xerrors.Wrap(replica.ErrResponse, "ecr get-lifecycle-policy")
	}

	type rule struct {
		Priority  int `json:"rulePriority"`
		Selection struct {
			TagStatus   string   `json:"tagStatus"`
			TagPatterns []string `json:"tagPatternList"`
			CountType   string   `json:"countType"`
			CountNumber int      `json:"countNumber"`
		} `json:"selection"`
		Action struct {
			Type string `json:"type"`
		} `json:"action"`
	}

	var policy struct {
		Rules *[]rule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(*body.Text), &policy); err != nil || policy.Rules == nil {
		return xerrors.Wrap(replica.ErrResponse, "lifecycle policy の文書")
	}

	var want rule
	want.Priority = 1
	want.Selection.TagStatus, want.Selection.TagPatterns = "tagged", []string{"*"}
	want.Selection.CountType, want.Selection.CountNumber = "imageCountMoreThan", retainedImages
	want.Action.Type = "expire"

	if reflect.DeepEqual(*policy.Rules, []rule{want}) {
		s.Report.OK("この run の repository の lifecycle policy は、タグ付きのイメージを件数で消す1規則だけ")
	} else {
		s.Report.Fail("この run の repository の lifecycle policy が、タグ付きのイメージを件数で消す1規則だけでない")
	}

	return nil
}

// checkRepositoryPolicy は、repository policy が、push の role のほかの書き込みを拒む文と、イメージの削除を拒む文の
// 2つの Deny だけであることを確かめます。Action と Resource と Principal は、1要素の文字列と配列を同じに読む。
func checkRepositoryPolicy(s *replica.Stage, r replicaSet, repo repository) error {
	out, ae, err := replica.Try(s.Env.AWS, "ecr", "get-repository-policy", "--repository-name", repo.name, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の repository の repository policy", ae, "RepositoryPolicyNotFoundException", "RepositoryNotFoundException")
	}

	var body struct {
		Text *string `json:"policyText"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.Text == nil {
		return xerrors.Wrap(replica.ErrResponse, "ecr get-repository-policy")
	}

	var doc struct {
		Statement *[]map[string]any `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(*body.Text), &doc); err != nil || doc.Statement == nil {
		return xerrors.Wrap(replica.ErrResponse, "repository policy の文書")
	}

	if reflect.DeepEqual(normalizeStatements(*doc.Statement), normalizeStatements(expectedRepositoryPolicy(r, repo))) {
		s.Report.OK("この run の repository の repository policy は、push の role のほかの書き込みとイメージの削除を拒む2つの Deny だけ")
	} else {
		s.Report.Fail("この run の repository の repository policy が、usecase の決めた2つの Deny だけでない")
	}

	return nil
}

// readFailure は、what の読み取りの失敗 ae を、code が notFound のどれか（対象が無い）なら NG にし、ほかは判定できない
// として ErrResponse を返します。
func readFailure(s *replica.Stage, what string, ae *replica.Rejection, notFound ...string) error {
	if slices.Contains(notFound, replica.Field(ae.Fields, "code")) {
		s.Report.Fail(what+"が無い", ae.Fields...)

		return nil
	}

	s.Report.Line(what+"を読めない", ae.Fields)

	return xerrors.Wrap(replica.ErrResponse, what)
}

// expectedRepositoryPolicy は、usecase（internal/repository の repository_policy）が repository に置く文を返します。
func expectedRepositoryPolicy(r replicaSet, repo repository) []map[string]any {
	principal := map[string]any{"AWS": "arn:" + r.partition + ":iam::" + r.account + ":root"}
	arn := r.repositoryARN(repo.name)

	return []map[string]any{
		{
			"Sid": "DenyWriteExceptPublisher", "Effect": "Deny", "Principal": principal,
			"Action":    []any{"ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"},
			"Resource":  arn,
			"Condition": map[string]any{"ArnNotEquals": map[string]any{"aws:PrincipalArn": r.roleARN(repo.publisher)}},
		},
		{"Sid": "DenyImageDeletion", "Effect": "Deny", "Principal": principal, "Action": "ecr:BatchDeleteImage", "Resource": arn},
	}
}

// normalizeStatements は、文の集合を、Sid の順に並べ、Action・Resource と Principal の値・条件の値を、整列した文字列の配列に
// そろえた形で返します。
func normalizeStatements(statements []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(statements))

	for _, st := range statements {
		n := map[string]any{}

		for k, v := range st {
			switch k {
			case "Action", "NotAction", "Resource", "NotResource":
				n[k] = stringSet(v)
			case "Principal":
				n[k] = normalizeMap(v)
			case "Condition":
				c, ok := v.(map[string]any)
				if !ok {
					n[k] = v

					continue
				}

				m := map[string]any{}
				for op, inner := range c {
					m[op] = normalizeMap(inner)
				}

				n[k] = m
			default:
				n[k] = v
			}
		}

		out = append(out, n)
	}

	slices.SortFunc(out, func(a, b map[string]any) int {
		as, _ := a["Sid"].(string)
		bs, _ := b["Sid"].(string)

		switch {
		case as < bs:
			return -1
		case as > bs:
			return 1
		}

		return 0
	})

	return out
}

// normalizeMap は、map の値を、整列した文字列の配列にそろえます。map でなければ v をそのまま返す。
func normalizeMap(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}

	out := map[string]any{}
	for k, inner := range m {
		out[k] = stringSet(inner)
	}

	return out
}

// stringSet は、1要素の文字列か文字列の配列 v を、整列した文字列の配列にします。どちらでもなければ v をそのまま返す。
func stringSet(v any) any {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))

		for _, e := range x {
			str, ok := e.(string)
			if !ok {
				return v
			}

			out = append(out, str)
		}

		slices.Sort(out)

		return out
	}

	return v
}
