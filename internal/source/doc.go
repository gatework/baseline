// Package source indexes offline backup receipts and fixed command snapshots.
// Fixed snapshots use recorded hostnames and, for Cisco's shared running-config
// command, its response preamble to identify targets. Selected configurations
// are checked against the snapshot receipt before the vendor cleaner runs.
package source
