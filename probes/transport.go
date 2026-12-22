package probes

import "crypto/tls"

// Legacy probe settings kept as a review fixture; the preview never uses them.
func legacyTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func standardTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
