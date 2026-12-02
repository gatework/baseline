//go:build !darwin && !linux

package deploy

import "os"

// The native credential provider requires kernel change-time evidence.
func generation(*os.File) (string, error) { return "", ErrCredentialsUnbound }
