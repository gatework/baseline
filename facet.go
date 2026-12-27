package baseline

import "github.com/gatework/netops/v2/evidence"

// Facets of the management-plane model. Each is an evidence.Dimension, so
// checks declare them in assess.Meta.Requires and extractors report them
// in an evidence.Coverage.
const (
	FacetAAA                     evidence.Dimension = "aaa"
	FacetManagementPaths         evidence.Dimension = "management_paths"
	FacetAAACommandAuthorization evidence.Dimension = "aaa_command_authorization"
	FacetAAAAccounting           evidence.Dimension = "aaa_accounting"
	FacetSSHAccess               evidence.Dimension = "ssh_access"
	FacetLogging                 evidence.Dimension = "logging"
	FacetLoggingSource           evidence.Dimension = "logging_source"
	FacetNTP                     evidence.Dimension = "ntp"
	FacetNTPSource               evidence.Dimension = "ntp_source"
	FacetNTPAuth                 evidence.Dimension = "ntp_auth"
	FacetClock                   evidence.Dimension = "clock"
	FacetSNMP                    evidence.Dimension = "snmp"
	FacetSNMPTrapHosts           evidence.Dimension = "snmp_trap_hosts"
	FacetLine                    evidence.Dimension = "line"
	FacetService                 evidence.Dimension = "service"
	FacetAccount                 evidence.Dimension = "account"
	FacetNAC                     evidence.Dimension = "nac"
	FacetInterface               evidence.Dimension = "interface"
	FacetVTYTransports           evidence.Dimension = "vty_transports" // availability of inbound protocol observations
	FacetWiredPorts              evidence.Dimension = "wired_ports"    // per-port inventory and authentication observations
	FacetTelnet                  evidence.Dimension = "telnet_state"
	FacetACL                     evidence.Dimension = "acl"
	// Comware distinguishes a registered ACL from proof of its effective source range.
	FacetACLSources     evidence.Dimension = "acl_sources"
	FacetSSHACLSources  evidence.Dimension = "ssh_acl_sources"
	FacetSNMPACLSources evidence.Dimension = "snmp_acl_sources"
)

// Facets returns every facet in report order.
func Facets() []evidence.Dimension {
	return append(CoreFacets(), FacetACLSources, FacetSSHACLSources, FacetSNMPACLSources)
}

// CoreFacets returns the shared management dimensions independently of optional ACL source-range proof.
func CoreFacets() []evidence.Dimension {
	return []evidence.Dimension{
		FacetAAA, FacetLogging, FacetNTP, FacetClock, FacetSNMP, FacetLine,
		FacetService, FacetSSHAccess, FacetManagementPaths, FacetAccount, FacetNAC, FacetInterface, FacetWiredPorts, FacetVTYTransports, FacetTelnet, FacetACL,
		FacetAAACommandAuthorization, FacetAAAAccounting, FacetLoggingSource, FacetSNMPTrapHosts,
		FacetNTPSource, FacetNTPAuth,
	}
}

// DialectFacet is the facet that is complete only for configurations of
// one dialect, such as "dialect.comware". Vendor text rules require it, so
// they run on that vendor's devices and are reported unsupported elsewhere.
func DialectFacet(dialect string) evidence.Dimension {
	return evidence.Dimension("dialect." + dialect)
}
