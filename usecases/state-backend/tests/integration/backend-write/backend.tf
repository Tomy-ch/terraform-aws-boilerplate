# bucket・key・region・kms_key_id・use_lockfile・encrypt は、検証の driver が init の -backend-config で複製の値を渡す。
terraform {
  backend "s3" {}
}
