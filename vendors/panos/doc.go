// Package panos extracts the management-plane posture of Palo Alto
// PAN-OS configurations in "set" format.
//
// Management access is restricted by "permitted-ip", which acts as the
// ACL of SSH, HTTPS and SNMP. Absent statements take PAN-OS defaults:
// telnet and HTTP disabled, SSH and HTTPS enabled. Administrators that
// authenticate through an authentication profile have no local login.
// NTP authentication is scoped to primary and secondary server slots.
// The aggregate Time.Auth flag requires authentication on every configured
// slot. A mode declaration by itself does not configure an NTP peer.
package panos
