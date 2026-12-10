# image-registry 手順書

## 1. 設定の概要

dev・stg・prd・sandbox の workload root が `image-registry` を呼び、CI の apply が repository と push の role を作る（[`usecases/image-registry/README.md`](../../usecases/image-registry/README.md)）。push の role の信頼条件は、発火側のリポジトリ（`Tomy-ch/go-boilerplate`）の environment `<env>-publish` の名前までしか見ない。そのため、environment の保護は発火側のリポジトリで人が置く（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定19）。

| 実施者 | 担当 |
| --- | --- |
| 発火側のリポジトリの管理者 | 4つの environment を置き、保護すること |
| このリポジトリの管理者 | env の root が image-registry を呼ぶ Pull Request の merge と、apply の後に発火側へ値を渡すこと |

environment を置くのは、image-registry を呼ぶ変更を含む最初の昇格の Pull Request を作る前である。sandbox はデプロイブランチを持たず、昇格の Pull Request の作成と更新で、merge の前に sandbox の workload root が apply される（`terraform-apply-sandbox.yaml`）。push の role が先にできると、発火側の workflow が名指した名前の environment が、保護なしで作られうる。

## 2. 設定完了後の状態

発火側のリポジトリに、`dev-publish`・`stg-publish`・`prd-publish`・`sandbox-publish` の4つの environment が在る。それぞれが次を満たす。

- required reviewers に所有者（user ID 182787471）が在る
- deployment branch policy が保護ブランチに限られている（`protected_branches` が `true`、`custom_branch_policies` が `false`）
- push に使うブランチが、実際に保護されている

## 3. 手順

### 3.0 発火側の OIDC の `sub` の形を確かめる

push の role の信頼条件は、所有者と repository の ID を含む immutable 形式の `sub` だけを受ける（[image-registry/ADR-0101](../../usecases/image-registry/docs/adr/0101-publisher-trust.md)）。

```bash
gh api repos/Tomy-ch/go-boilerplate/actions/oidc/customization/sub
```

`use_immutable_subject` が `true` で、`sub_claim_prefix` が `repo:Tomy-ch@182787471/go-boilerplate@1012007660` であること。違えば先へ進まない。

### 3.1 environment が在るかを、一覧で確かめる

一覧を読めることを確かめ、4つの名前のそれぞれが在るかを、一覧に名前が在るかどうかで見分ける。名前ごとの取得（`GET .../environments/<名前>`）の応答は、無いときの status code を GitHub の REST の文書が載せないので、在るかの判定に使わない。

```sh
names=$(gh api --paginate repos/Tomy-ch/go-boilerplate/environments --jq '.environments[].name') && for e in dev stg prd sandbox; do printf '%s\n' "$names" | grep -qx "$e-publish" && echo "$e-publish: 在る" || echo "$e-publish: 無い"; done
```

- 一覧の読み取り（`gh api`）が失敗すれば、何も出さずに止まる。権限か通信を直して読み直す
- `無い`: 3.2 で作る
- `在る`: 3.2 で PUT しない。3.3 で今の reviewer と deployment branch policy を読み、弱くなる差分が無いことを確かめてから、その名前だけを別に扱う

### 3.2 無かった名前だけを、1つずつ作る

`<名前>` を `dev-publish` などに置き換え、1つずつ打つ。途中で失敗したら止まり、3.1 から読み直す。

```sh
gh api -X PUT "repos/Tomy-ch/go-boilerplate/environments/<名前>" --input - <<'JSON'
{"reviewers":[{"type":"User","id":182787471}],"prevent_self_review":false,"deployment_branch_policy":{"protected_branches":true,"custom_branch_policies":false}}
JSON
```

- `protected_branches` と `custom_branch_policies` は逆の値にする。同じ値は 422 で拒まれる（GitHub REST「Create or update an environment」）
- `prevent_self_review` を `false` にするのは、reviewer が所有者1人だからである。`true` にすると、所有者が起動した push を誰も承認できない

### 3.3 保護を確かめる

4つの名前のそれぞれで、reviewer と deployment branch policy を読む。

```sh
for e in dev stg prd sandbox; do gh api "repos/Tomy-ch/go-boilerplate/environments/$e-publish" --jq "{name, reviewers: [.protection_rules[] | select(.reviewers) | .reviewers[].reviewer.id], branch: .deployment_branch_policy}"; done
```

- `reviewers` が `[182787471]` であること
- `branch` が `{"protected_branches":true,"custom_branch_policies":false}` であること。`null` は、すべてのブランチから入れる状態なので、直す

push に使うブランチが保護されていることを確かめる。保護されていなければ、どのブランチからも environment に入れない。

```sh
gh api repos/Tomy-ch/go-boilerplate/branches/<push に使うブランチ> --jq .protected
```

`true` であること。

### 3.4 apply の後に、発火側へ値を渡す

env の workload root の apply の後、env ごとに次の2つを発火側の workflow の設定へ渡す。

- `image_registry_repositories["app"].url`（push の宛先）
- `image_registry_publisher_role_arns["app"]`（assume する role）

どちらも名前の規則から決まる。`<アカウントの ID>.dkr.ecr.ap-northeast-1.amazonaws.com/tabp-<env>/app` と `arn:aws:iam::<アカウントの ID>:role/tabp-<env>-ecr-publish-app` である。
