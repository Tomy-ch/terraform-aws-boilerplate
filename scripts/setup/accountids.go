package main

import (
	"encoding/json"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// accountIDsParameter は、メンバーアカウントの ID の parameter の名前の、project の後ろ（organization-baseline の
// internal/account-ids）。
const accountIDsParameter = "/organization-baseline/account-ids"

// orgIdentity は、organizations describe-organization から読む、組織の ID と管理アカウントの ID。
type orgIdentity struct {
	id         string
	management string
}

// readOrgIdentity は、組織の管理アカウントの ID が12桁であることまでを確かめる。組織の ID の形は、使う側が確かめる。
func readOrgIdentity(c *client) (orgIdentity, error) {
	var org struct {
		Organization struct {
			ID              string `json:"Id"`
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}

	if err := c.read(&org, "organizations", "describe-organization"); err != nil {
		return orgIdentity{}, quietAWS("organizations describe-organization", err)
	}

	if !accountID.MatchString(org.Organization.MasterAccountID) {
		return orgIdentity{}, xerrors.Wrap(errAWSResponse, "organizations describe-organization: 管理アカウントの ID を読めません")
	}

	return orgIdentity{id: org.Organization.ID, management: org.Organization.MasterAccountID}, nil
}

// readAccountIDs は、env からアカウントの ID への対応表。readAccountIDsParameter の対応表の managementEnv に management
// を上書きで足す（env の root の local.account_ids と同じ解き方）。
func readAccountIDs(c *client, partition, project, management string) (map[string]string, error) {
	ids, err := readAccountIDsParameter(c, partition, project, management)
	if err != nil {
		return nil, err
	}

	ids[managementEnv] = management

	return ids, nil
}

// readAccountIDsParameter は、管理アカウント management が RAM で組織へ共有する、メンバーアカウントの ID の parameter
// （organization-baseline の internal/account-ids）を完全な ARN で読んだ対応表。何も足さない。ID が12桁でない値か空の env
// が1つでも在れば errAWSResponse。
func readAccountIDsParameter(c *client, partition, project, management string) (map[string]string, error) {
	name := "arn:" + partition + ":ssm:" + c.region + ":" + management + ":parameter/" + project + accountIDsParameter

	var param struct {
		Parameter struct {
			Value string `json:"Value"`
		} `json:"Parameter"`
	}

	if err := c.read(&param, "ssm", "get-parameter", "--name", name); err != nil {
		return nil, quietAWS("ssm get-parameter", err)
	}

	var ids map[string]string
	if err := json.Unmarshal([]byte(param.Parameter.Value), &ids); err != nil || ids == nil {
		return nil, xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter を読めません")
	}

	for env, id := range ids {
		if env == "" || !accountID.MatchString(id) {
			return nil, xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter に、12桁でない ID か空の env が在ります")
		}
	}

	return ids, nil
}
