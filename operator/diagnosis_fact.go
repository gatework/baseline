package operator

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline/internal/tz"
)

// ruleFact is a closed set of measurements. Never copy arbitrary report
// field values or display strings across the assistant boundary.
type ruleFact struct {
	Property string `json:"property"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
}

func fieldValue(f assess.Finding, key string) string {
	for _, v := range f.Fields {
		if v.Key == key {
			return v.Value
		}
	}
	return ""
}

func measurement(f assess.Finding) *ruleFact {
	switch f.Rule {
	case "clock.timezone":
		return timezoneMeasurement(f)
	case "service.telnet", "service.http", "service.sshv1":
		return &ruleFact{"service", "disabled", "enabled"}
	case "logging.enabled", "ntp.enabled", "service.ssh":
		return &ruleFact{"service", "enabled", "not_enabled"}
	case "service.ssh_acl":
		return reasonFact(f, "ssh_access", "restricted", "not_restricted_or_invalid_acl", "unrestricted", "missing_acl", "undefined_acl")
	case "logging.source", "ntp.source":
		return reasonFact(f, "source_interface", "configured_as_required", "missing_or_mismatched", "missing", "mismatched")
	case "ntp.auth":
		return &ruleFact{"ntp_authentication", "enabled", "not_enabled"}
	case "aaa.servers", "logging.hosts", "ntp.servers", "snmp.trap_hosts":
		return listMeasurement(f)
	case "aaa.login_fallback":
		switch fieldValue(f, "deviation") {
		case "local_fallback":
			return &ruleFact{"local_fallback", "present", "missing"}
		case "method_none.login", "method_none.command", "method_none.authorization":
			return &ruleFact{"method_none", "absent", "present"}
		}
	case "aaa.login_remote":
		return reasonFact(f, "remote_login", "policy_match", "missing_or_mismatched", "missing_method_set", "not_remote", "protocol_mismatch")
	case "aaa.command_authorization", "aaa.accounting":
		parts := f.Subject.Parts()
		if len(parts) > 0 && parts[len(parts)-1].Kind == "line" {
			return &ruleFact{"line_switch", "enabled", "not_enabled"}
		}
		return &ruleFact{"first_method", "remote", "not_remote"}
	case "aaa.server_rank":
		return &ruleFact{"primary_server", "present", "missing"}
	case "aaa.server_key":
		return &ruleFact{"shared_key", "configured", "missing"}
	case "snmp.default_community":
		return &ruleFact{"forbidden_communities", "0", "1"}
	case "snmp.write_community":
		return &ruleFact{"writable_communities", "0", "1"}
	case "snmp.community_acl":
		return &ruleFact{"communities_without_restricted_acl", "0", "1"}
	case "snmp.v3_only":
		return &ruleFact{"legacy_snmp_versions", "absent", "present"}
	case "snmp.v3_privacy":
		return reasonFact(f, "snmp_user", "auth_priv", "missing_auth_or_privacy", "missing_auth_and_privacy", "missing_privacy", "missing_auth")
	case "snmp.location":
		return &ruleFact{"snmp_location", "configured", "missing"}
	default:
		return accessMeasurement(f)
	}
	return nil
}

func timezoneMeasurement(f assess.Finding) *ruleFact {
	if f.Expected == "" && f.Actual == "" {
		return &ruleFact{"utc_offset", "configured", "missing"}
	}
	want, ok := tz.ParseFormat(f.Expected)
	if ok && f.Expected == tz.Format(want) && f.Actual == "" {
		return &ruleFact{"utc_offset", tz.Format(want), "missing"}
	}
	got, known := tz.ParseFormat(f.Actual)
	if ok && known && f.Expected == tz.Format(want) && f.Actual == tz.Format(got) {
		return &ruleFact{"utc_offset", tz.Format(want), tz.Format(got)}
	}
	return nil
}

func accessMeasurement(f assess.Finding) *ruleFact {
	switch f.Rule {
	case "line.vty_aaa":
		return &ruleFact{"login_authentication", "aaa", "not_aaa"}
	case "line.vty_ssh_only":
		return &ruleFact{"inbound_telnet", "forbidden", "allowed"}
	case "line.console_auth":
		return &ruleFact{"console_authentication", "required", "none"}
	case "line.idle_timeout":
		limit, ok := numericField(f, "max_idle_seconds")
		if ok && limit > 0 && limit%60 == 0 {
			expected := strconv.Itoa(limit)
			switch observed := fieldValue(f, "idle_seconds"); observed {
			case "unset", "disabled":
				return &ruleFact{"max_idle_seconds", expected, observed}
			}
			if actual, known := numericField(f, "idle_seconds"); known && actual > limit {
				return &ruleFact{"max_idle_seconds", expected, strconv.Itoa(actual)}
			}
		}
		return &ruleFact{"idle_timeout", "bounded", "missing_or_excessive"}
	case "account.forbidden":
		return &ruleFact{"forbidden_account", "absent", "present"}
	case "account.allowed":
		return &ruleFact{"account_allowlist", "included", "not_included"}
	case "account.password_hash":
		return &ruleFact{"password_storage", "hashed", "not_hashed"}
	case "account.password_set":
		return &ruleFact{"login_password", "configured", "missing"}
	case "account.services":
		return &ruleFact{"forbidden_services", "absent", "present"}
	case "nac.dot1x":
		return deploymentMeasurement(f)
	case "nac.ports":
		return &ruleFact{"port_authentication", "policy_match", "not_compliant"}
	case "nac.domain":
		return &ruleFact{"authentication_domain", "policy_match", "missing_or_mismatched"}
	case "nac.method":
		return &ruleFact{"authentication_method", "policy_match", "mismatched"}
	case "iface.edge":
		return &ruleFact{"edge_port", "enabled", "not_enabled"}
	case "iface.description":
		return &ruleFact{"description", "configured", "missing"}
	case "iface.vlan1":
		return &ruleFact{"access_vlan", "not_1", "1"}
	}
	if strings.HasPrefix(string(f.Rule), "text.") {
		switch fieldValue(f, "kind") {
		case "missing":
			return &ruleFact{"required_statement", "present", "missing"}
		case "unexpected":
			return &ruleFact{"forbidden_statement", "absent", "present"}
		}
	}
	return nil
}

func listMeasurement(f assess.Finding) *ruleFact {
	switch fieldValue(f, "problem") {
	case "missing":
		return &ruleFact{"required_endpoint", "present", "missing"}
	case "unexpected":
		n := 0
		for _, field := range f.Fields {
			if field.Key == "endpoint" {
				n++
			}
		}
		if n > 0 {
			return &ruleFact{"unexpected_endpoints", "0", strconv.Itoa(n)}
		}
		return &ruleFact{"unexpected_endpoints", "absent", "present"}
	case "order":
		return &ruleFact{"endpoint_order", "policy_match", "mismatched"}
	case "too_few":
		minimum, ok := numericField(f, "minimum")
		observed, known := numericField(f, "observed_count")
		if ok && known && minimum > observed {
			return &ruleFact{"minimum_endpoints", strconv.Itoa(minimum), strconv.Itoa(observed)}
		}
		return &ruleFact{"endpoint_count", "at_least_minimum", "below_minimum"}
	}
	return nil
}

func deploymentMeasurement(f assess.Finding) *ruleFact {
	switch f.Expected {
	case "consistent", "required", "off":
		switch reason := fieldValue(f, "reason"); reason {
		case "unexpected_dot1x", "global_disabled", "deployment_required", "no_dot1x_interface", "no_ready_ports":
			return &ruleFact{"dot1x_deployment", f.Expected, reason}
		}
	}
	return nil
}

func reasonFact(f assess.Finding, property, expected, fallback string, valid ...string) *ruleFact {
	reason := fieldValue(f, "reason")
	if !slices.Contains(valid, reason) {
		reason = fallback
	}
	return &ruleFact{property, expected, reason}
}

func numericField(f assess.Finding, key string) (int, bool) {
	raw := fieldValue(f, key)
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == raw
}
