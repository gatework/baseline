// Package report is the result of a baseline run: per device, the
// findings (open or waived), the outcome of every check and the facet
// coverage; across devices, the compliance matrix and summaries by check,
// severity and vendor.
//
// A check's status on a device is one of: pass, fail (an open finding),
// waived (every finding waived), unsupported (the vendor lacks a required
// facet), not_applicable (outside the rule's scope), incomplete (missing
// evidence), disabled (the policy turned it off) or error. An open finding
// remains a failure when some evidence is missing. Health.PartialFailures
// counts those failures independently of the compliance rate.
package report
