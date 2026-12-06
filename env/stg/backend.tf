# bucket と kms_key_id は init の -backend-config で渡す（scripts/tf-local の ci-prepare と local-prepare が組む）。
terraform {
  backend "s3" {
    key          = "workload/terraform.tfstate"
    region       = "ap-northeast-1"
    use_lockfile = true
    encrypt      = true
  }
}
