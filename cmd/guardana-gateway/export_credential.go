package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/guardana/control/internal/brand"
	"github.com/guardana/control/internal/gatewayconfig"
)

// warnReadableHeaders writes to stderr, for each export header the
// configuration file sets while its group or others may read the file, a
// warning naming the header and the file, never the value.
func warnReadableHeaders(stderr io.Writer, cfg *gatewayconfig.Config) {
	keys, mode := cfg.ExportHeadersOthersMayRead()
	for _, key := range keys {
		writeLine(stderr, oneLine(fmt.Sprintf("%s: run: warning: %s is set in %s, which its group or others may read (mode %04o), "+
			"so they may read the credential; put the collector's credential in %s, a file of mode 0600 that the plane's account owns",
			brand.Gateway, key, cfg.File(), mode, gatewayconfig.AuthorizationFileKey)))
	}
}

// exportCredentialWarning is what doctor's export check warns of an export
// whose Authorization header is missing or holds only spaces, which the
// exporter sends as no value, and the empty string for one that holds a value.
func exportCredentialWarning(cfg *gatewayconfig.Config) string {
	if value := cfg.Export.Headers[gatewayconfig.AuthorizationHeader]; strings.Trim(value, " \t") != "" {
		return ""
	}
	return fmt.Sprintf("       warning: export: no value in %s%s and no %s, so the export carries no credential and the collector may refuse it",
		gatewayconfig.HeadersPrefix, gatewayconfig.AuthorizationHeader, gatewayconfig.AuthorizationFileKey)
}
