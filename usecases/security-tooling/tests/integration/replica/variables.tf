variable "project" {
  description = "複製の project。`itst` に実行の識別子を続ける。複製の名前と tag `tabp:run` の値になる。"
  type        = string
  nullable    = false

  # 名前の上限で最も短いのは rule（64文字）で、`-security-sec-guardduty` を除いて41文字まで受けられる。上限は既存の fixture と同じ
  # 16文字に揃える。常駐の project は itst で始まらない。
  validation {
    condition     = can(regex("^itst[0-9a-z]{2,12}$", var.project))
    error_message = "project は itst で始め、実行の識別子（英小文字・数字の2-12文字）を続けてください。"
  }
}
