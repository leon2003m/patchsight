package vuln

import (
	"encoding/json"
	"fmt"

	"patchsight/internal/inventory"
)

// buildAPKSBOM is buildSBOM for an Alpine Linux image: pkg:apk purls in the namespace "alpine" with the
// architecture and the release (major.minor) as qualifiers, and the origin package (the source the Alpine
// advisories name) as SrcName/SrcVersion. Checked with Trivy 0.75 and its DB of December 2026: the
// operating-system component "alpine" with the version "3.12" and these purls give the findings
// of the Alpine secdb (the origin matters: libcrypto1.1 is matched as openssl).
func buildAPKSBOM(os inventory.OS, pkgs []inventory.Package) ([]byte, error) {
	b := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Components: []component{{BOMRef: "os", Type: "operating-system", Name: inventory.OSAlpine, Version: os.Version}}}
	for i, p := range pkgs {
		purl := fmt.Sprintf("pkg:apk/alpine/%s@%s?arch=%s&distro=%s", escape(p.Name), escape(p.Version), escape(p.Arch), escape(os.Version))
		src, srcVer := p.SourceName, p.SourceVersion
		if src == "" {
			src, srcVer = p.Name, p.Version
		}
		b.Components = append(b.Components, component{BOMRef: fmt.Sprintf("pkg-%d", i), Type: "library", Name: p.Name, Version: p.Version, PURL: purl,
			Properties: []property{{"aquasecurity:trivy:SrcName", src}, {"aquasecurity:trivy:SrcVersion", srcVer}}})
	}
	return json.Marshal(b)
}

// apkCanarySources are packages every Alpine release has advisories for (see canarySources).
var apkCanarySources = []string{"musl", "busybox", "openssl", "zlib"}
