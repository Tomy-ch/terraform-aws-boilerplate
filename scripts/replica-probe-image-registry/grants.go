package main

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ecrContextKey は、ECR が repository の暗号化の grant に付ける暗号化コンテキストの key。値は repository の ARN。
const ecrContextKey = "aws:ecr:arn"

const (
	retireInterval = 15 * time.Second
	retireAttempts = 10
)

// grants は、ECR が repository ごとに鍵の grant を作ったことを確かめます。記録の鍵の grant を、暗号化コンテキストの
// repository の ARN で帰属させ、この run の repository のどれにも grant が在ること。
func grants(s *replica.Stage) error {
	r, err := replicaOf(s)
	if err != nil {
		return err
	}

	list, err := listGrants(s, r)
	if err != nil {
		return err
	}

	if len(list) == 0 {
		return xerrors.Wrap(replica.ErrResponse, "kms list-grants が grant を1つも返さない")
	}

	owned := map[string]int{}

	for _, g := range list {
		owned[g]++
	}

	count := publicdiag.Field{Name: "count", Value: strconv.Itoa(len(list))}

	for _, repo := range r.repositories {
		if owned[r.repositoryARN(repo.name)] == 0 {
			s.Report.Fail("この run の repository の1つに、鍵の grant が無い", count)

			return nil
		}

		delete(owned, r.repositoryARN(repo.name))
	}

	if len(owned) > 0 {
		s.Report.Fail("鍵の grant に、この run の repository でない repository のものが在る", count)

		return nil
	}

	s.Report.OK("この run のどの repository にも、鍵の grant が在る", count)

	return nil
}

// grantsRetired は、destroy の後に、ECR が repository の削除で鍵の grant を廃止したことを確かめる段を返します。同じ run の
// grants と destroy-clean が通っているときだけ数え、retireInterval を空けて retireAttempts 回まで読み、完全に読めた空の一覧を
// 待つ。
func grantsRetired(c clock) func(*replica.Stage) error {
	return func(s *replica.Stage) error {
		r, err := replicaOf(s)
		if err != nil {
			return err
		}

		for _, step := range []string{"grants", replica.StepDestroyClean} {
			if !passed(s, step) {
				return xerrors.Wrap(replica.ErrPrecondition, "同じ run の grants か destroy-clean が通っていない")
			}
		}

		for i := range retireAttempts {
			if i > 0 {
				c.sleep(retireInterval)
			}

			list, err := listGrants(s, r)
			if err != nil {
				return err
			}

			if len(list) == 0 {
				s.Report.OK("repository の削除の後、鍵の grant が残っていない")

				return nil
			}
		}

		s.Report.Fail("repository の削除の後、待っても鍵の grant が残っている")

		return nil
	}
}

// listGrants は、記録の鍵の grant を、それぞれの帰属（暗号化コンテキストの repository の ARN）で返します。要求が拒まれた、
// 応答を読めない、Grants の欄が無い、続きの頁が在る（Truncated が false でない値で在るか、NextMarker が null でも在る）、帰属の
// 欄の無い grant が在る、のどれも ErrResponse にする。
func listGrants(s *replica.Stage, r replicaSet) ([]string, error) {
	out, ae, err := replica.Try(s.Env.AWS, "kms", "list-grants", "--key-id", r.keyID, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return nil, err
	case ae != nil:
		s.Report.Line("kms list-grants が拒まれた", ae.Fields)

		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-grants")
	}

	type context struct {
		Subset map[string]string `json:"EncryptionContextSubset"`
		Equals map[string]string `json:"EncryptionContextEquals"`
	}

	var body struct {
		Grants *[]struct {
			Constraints *context `json:"Constraints"`
		} `json:"Grants"`
		Truncated  json.RawMessage `json:"Truncated"`
		NextMarker json.RawMessage `json:"NextMarker"`
	}
	if err := json.Unmarshal(out, &body); err != nil || body.Grants == nil || (body.Truncated != nil && string(body.Truncated) != "false") ||
		body.NextMarker != nil {
		return nil, xerrors.Wrap(replica.ErrResponse, "kms list-grants")
	}

	list := make([]string, 0, len(*body.Grants))

	for _, g := range *body.Grants {
		var owner string
		if g.Constraints != nil {
			owner = g.Constraints.Subset[ecrContextKey]
			if owner == "" {
				owner = g.Constraints.Equals[ecrContextKey]
			}
		}

		if owner == "" {
			return nil, xerrors.Wrap(replica.ErrResponse, "kms list-grants の grant が、repository の帰属の欄を持たない")
		}

		list = append(list, owner)
	}

	return list, nil
}

// passed は、同じ run の段 step の結果が 0（合う）かを返します。結果が無いか、読めないか、0 でなければ false を返す。
// 読み方は、検証の driver の verdict と同じ（前後の空白を除いた整数）にする。
func passed(s *replica.Stage, step string) bool {
	raw, err := s.Env.ReadFile(filepath.Join(s.Args.Work, replica.ResultsDir, step))
	if err != nil {
		return false
	}

	code, err := strconv.Atoi(strings.TrimSpace(string(raw)))

	return err == nil && code == 0
}
