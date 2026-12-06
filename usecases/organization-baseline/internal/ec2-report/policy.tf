# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,4bc4dd4c-7d8d-405e-a0fb-57fa4c31b4d9
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# 4bc4dd4c（HTTP の要求を受ける）: Resource を local の Bucket の ARN で組むので KICS が TLS の Deny を読めない。TLS の Deny は Unit Test（tests/policy.tftest.hcl）が文書の完全一致で固定する。撤回: KICS が local で組んだ Resource を読めるようになったとき。

# Deny だけを持つ。書き込みの許可は role の identity policy が持つ（organization-baseline/ADR-0102 決定1）。
resource "aws_s3_bucket_policy" "this" {
  # 文書が鍵の ARN を名指すので、作成の plan では文書が決まらない。id で指して、Bucket と同じ plan で作る組として
  # resource_policy_exclusive の 03 の数えから外す。指す先（02）は次の plan から確かめる。
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyObjectWriteByOthers"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:PutObject", "s3:ReplicateObject"]
        Resource  = "${local.bucket_arn}/*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.role_arn } }
      },
      # header の無い書き込みは既定の暗号化が report の鍵で暗号化する。header が在れば、aws:kms と report の鍵に限る。
      # 否定の演算子は条件キーが無い要求で真になるので、Null で header が在ることを確かめてから値を比べる
      # （organization-baseline/ADR-0102 決定1）。鍵の条件の値は鍵の ARN の形で書く（Amazon S3 User Guide「Using server-side
      # encryption with AWS KMS keys (SSE-KMS)」の「Requiring server-side encryption」）。
      {
        Sid       = "DenyObjectWriteWithOtherEncryption"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/*"
        Condition = {
          Null            = { "s3:x-amz-server-side-encryption" = "false" }
          StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
        }
      },
      {
        Sid       = "DenyObjectWriteWithOtherKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/*"
        Condition = {
          Null            = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "false" }
          StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.this.arn }
        }
      },
      # aws:kms を名指して鍵を名指さない書き込みは、S3 が AWS 管理の鍵（aws/s3）で暗号化する（Amazon S3 User Guide
      # 「Specifying server-side encryption with AWS KMS (SSE-KMS)」）。
      {
        Sid       = "DenyObjectEncryptionWithManagedKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/*"
        Condition = {
          StringEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
          Null         = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "true" }
        }
      },
      {
        Sid       = "DenyObjectDeletion"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:ReplicateDelete"]
        Resource  = "${local.bucket_arn}/*"
      },
    ]
  })

  # 同じ Bucket への PutBucketPolicy と PutPublicAccessBlock の並行は OperationAborted で落ちうる。
  depends_on = [aws_s3_bucket_public_access_block.this, aws_s3_bucket_ownership_controls.this]
}
