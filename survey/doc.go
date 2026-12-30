// Package survey derives candidate policy settings from offline device
// evidence, globally and by region and site. A device with complete evidence
// casts one vote when its active paths agree on a value. Eligible devices with
// absent settings, different values across paths, incomplete evidence or a
// missing capture count towards the denominator. Devices whose vendor declares
// a setting unsupported are excluded from its denominator.
//
// Ordered server lists retain their effective order. Exact endpoint mode
// preserves VRF, port and effective source. The default threshold requires
// three distinct supporting devices in addition to the requested ratio.
// Tied values do not produce expectations. Site exceptions are compared to the inventory's region and
// survive regional templates. Source interfaces are reported as local settings.
// Secrets such as community names and keys are never surveyed.
package survey
