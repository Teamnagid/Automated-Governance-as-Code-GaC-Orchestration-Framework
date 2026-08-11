
package governance.insider_threat

default allow = true
default action = "MONITOR"

action = "ISOLATE_ACCOUNT" {
    input.risk_score > 0.5917489880002703
}

action = "REVOKE_PRIVILEGES" {
    input.risk_score > 0.40
    input.risk_score <= 0.5917489880002703
    input.is_after_hours == true
}

allow = false {
    action != "MONITOR"
}
