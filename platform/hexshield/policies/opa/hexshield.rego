package hexshield.authz

default allow := false

allow if {
  has_operator_role
  mfa_ok
  input.device_managed == true
  not input.device_revoked
  workload_ok
}

deny_reason := "AUTHORIZED" if {
  allow
}

deny_reason := "ROLE_MISSING" if {
  not has_operator_role
}

deny_reason := "MFA_REQUIRED" if {
  has_operator_role
  not mfa_ok
}

deny_reason := "MANAGED_DEVICE_REQUIRED" if {
  has_operator_role
  mfa_ok
  input.device_managed != true
}

deny_reason := "DEVICE_REVOKED" if {
  has_operator_role
  mfa_ok
  input.device_managed == true
  input.device_revoked == true
}

deny_reason := "WORKLOAD_IDENTITY_REQUIRED" if {
  has_operator_role
  mfa_ok
  input.device_managed == true
  not input.device_revoked
  workload_policy_enabled
  not input.workload_identity
}

deny_reason := "WORKLOAD_IDENTITY_NOT_ALLOWED" if {
  has_operator_role
  mfa_ok
  input.device_managed == true
  not input.device_revoked
  workload_policy_enabled
  input.workload_identity
  not workload_ok
}

has_operator_role if {
  input.roles[_] == "operator"
}

mfa_ok if {
  input.mfa_level == "mfa"
}

mfa_ok if {
  input.mfa_level == "step_up"
}

workload_ok if {
  not workload_policy_enabled
}

workload_ok if {
  workload_policy_enabled
  input.workload_identity == input.allowed_workload_identities[_]
}

workload_policy_enabled if {
  count(input.allowed_workload_identities) > 0
}
