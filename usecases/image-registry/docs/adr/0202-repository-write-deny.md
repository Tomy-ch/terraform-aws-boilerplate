# ADR-0202: repository policy は Allow を持たず、push の role 以外の書き込みとイメージの削除を拒否する

- Status: Accepted
- Date: 2026-11-19
- Scope: image-registry
- Related: repository-wide/ADR-0301, image-registry/ADR-0102

## Context

ECR の repository へのアクセスは、同じアカウントの IAM の policy と repository policy の組で決まる。repository の pull は同じアカウントの Compute の Execution Role が IAM で持つ（#94。越境の pull は無い）。不変タグは同じタグの上書きを止めるが、タグを消してから同じタグで push することは止めない。同じアカウントの別の主体が IAM で書き込みの権限を得れば、push の role を通らずにイメージを置ける。

## Decision

1. repository policy は Allow を持たない。
2. 次の2つの Deny を持つ。Principal はアカウント（`arn:<partition>:iam::<account>:root`）とする。
   - `ecr:CompleteLayerUpload`・`ecr:InitiateLayerUpload`・`ecr:PutImage`・`ecr:UploadLayerPart` を、`aws:PrincipalArn` がその repository の push の role でない主体に拒否する
   - `ecr:BatchDeleteImage` を条件なしに拒否する。イメージを消すのは lifecycle policy だけとする
3. repository policy は repository に1つで、repository と同じファイルに置く。KICS の 69e7c320 は同じファイルの policy だけを見る。
4. 決定2 の文は、`Resource` も `NotResource` も持たない。文は repository policy が付く repository にだけ効く。

## 公式推奨から外れる点（repository-wide/ADR-0207 決定11）

- 外れる公式推奨: Amazon ECR User Guide の「Private repository policy examples」の例は、どの文も `"Resource": "*"` を持つ
- 外れる理由: ECR の SetRepositoryPolicy は、文に `Resource` を持つ repository policy を、値が `"*"` でも、例と同じ形の Allow の文でも、`InvalidParameterException`（Invalid repository policy provided）で受けない。`Resource` を外した同じ文は受ける。sandbox で確かめた
- ユースケース上の制約: 決定2 の2つの Deny を repository に置くには、SetRepositoryPolicy が受ける文書でなければならない
- 影響: security・availability・cost のどれも変わらない。repository policy の文は、`Resource` の有無に依らず、その repository にだけ効く
- 代替案: 例の形の `"Resource": "*"`（ECR が受けない）。repository policy を置かず IAM だけで拒む（案A。同じアカウントの主体の書き込みと削除を止められない）
- 見直し条件: ECR が repository policy の文の `Resource` を受けるようになったとき（例の形に戻す）

## 検討した代替案

### 案A: repository policy を置かない

同じアカウントの IAM の権限だけで書き込みと削除ができる。KICS の 69e7c320 が所見を出す。

### 案B: Principal を `"*"` にする

アカウントの外の主体も覆えるが、Trivy の AVD-AWS-0032 は Effect を見ずに Principal `"*"` を所見とし、抑止が要る。アカウントの外の主体は Allow が無いので元から書けない。

## 保証範囲

- 保証すること: repository policy の形として、push の role 以外の書き込みとイメージの削除が拒否されること
- 保証しないこと: Principal にアカウントを置いた Deny が、検証の role のほかの IAM 主体にも効くこと。`ecr:BatchDeleteImage` の Deny が lifecycle による削除を止めないこと。どちらも Integration は見ない

## 検証方法

- Unit Test: `internal/repository/tests/repository.tftest.hcl` の `repository_policy_names_this_repository_and_publisher`
- Policy Test（`plan.image_registry`）: Allow の不在（`PLAN-ECR-07`）、書き込みの Deny の Action・Principal・条件の形（`PLAN-ECR-08`）、削除の Deny（`PLAN-ECR-09`）、どちらの文も `Resource` と `NotResource` を持たないこと（`PLAN-ECR-08`・`09`。決定4）、repository ごとに1つ（`PLAN-ECR-10`）
- Security: KICS 69e7c320、Trivy AVD-AWS-0032、Checkov CKV_AWS_32
- Integration（sandbox の複製）: `policy-deny` が、決定2 の2つの Deny が検証の role の `ecr:PutImage` と `ecr:BatchDeleteImage` を、resource-based policy の明示の Deny で拒むことを見る

## 影響

イメージを手で消すには repository policy を変える Pull Request が要る。

## 見直し条件

- 別のアカウントからの pull を扱うとき（#94 が変わったとき）
- 実 AWS で、決定2 の Deny が効かないか、lifecycle を止めると分かったとき
- ECR が repository policy の文の `Resource` を受けるようになったとき（決定4 を外し、公式の例の形に戻す）
