package vuln

import (
	"encoding/json"
	"fmt"
	"strings"

	"patchsight/internal/inventory"
)

// rpmTarget is what Trivy needs to match the packages of one RPM distribution.
// It was found by scanning SBOMs with the real trivy (0.75, DB of December 2026):
//   - the "operating-system" component carries Trivy's family name (for SLES the
//     long name "suse linux enterprise server");
//   - the namespace of the pkg:rpm purl is part of the match: rocky/redhat/centos
//     use their own name, AlmaLinux needs "alma" (not "almalinux"), Oracle needs
//     "oracle" (not "oraclelinux"), SLES needs "suse" and Leap needs "opensuse";
//     a wrong namespace gives zero findings and no error.
type rpmTarget struct {
	osName string // name of the operating-system component
	ns     string // purl namespace
	distro string // prefix of the distro qualifier ("<prefix>-<version>")
}

var rpmTargets = map[string]rpmTarget{
	inventory.OSRedHat:       {"redhat", "redhat", "rhel"},
	inventory.OSCentOS:       {"centos", "centos", "centos"},
	inventory.OSRocky:        {"rocky", "rocky", "rocky"},
	inventory.OSAlma:         {"alma", "alma", "alma"},
	inventory.OSOracle:       {"oracle", "oracle", "ol"},
	inventory.OSFedora:       {"fedora", "fedora", "fedora"},
	inventory.OSSLES:         {"suse linux enterprise server", "suse", "sles"},
	inventory.OSOpenSUSELeap: {"opensuse-leap", "opensuse", "opensuse-leap"},
}

// buildRPMSBOM is buildSBOM for an RPM host: pkg:rpm purls with the epoch and
// arch as qualifiers and the version without epoch, the source RPM as
// SrcName/SrcVersion/SrcRelease/SrcEpoch properties (Trivy's own names).
func buildRPMSBOM(os inventory.OS, pkgs []inventory.Package, lang []inventory.LangPackage) ([]byte, error) {
	t, ok := rpmTargets[os.ID]
	if !ok {
		return nil, ErrUnsupportedOS
	}
	b := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Components: []component{{BOMRef: "os", Type: "operating-system", Name: t.osName, Version: os.Version}}}
	distro := t.distro + "-" + os.Version
	for i, p := range pkgs {
		epoch, ver := splitEpoch(p.Version)
		purl := fmt.Sprintf("pkg:rpm/%s/%s@%s?arch=%s", t.ns, escape(p.Name), escape(ver), escape(p.Arch))
		if epoch != "" {
			purl += "&epoch=" + escape(epoch)
		}
		purl += "&distro=" + escape(distro)
		c := component{BOMRef: fmt.Sprintf("pkg-%d", i), Type: "library", Name: p.Name, Version: p.Version, PURL: purl}
		if p.SourceName != "" {
			srcEpoch, srcVer := splitEpoch(p.SourceVersion)
			srcVer, srcRel := splitRelease(srcVer)
			c.Properties = []property{{"aquasecurity:trivy:SrcName", p.SourceName}, {"aquasecurity:trivy:SrcVersion", srcVer}}
			if srcRel != "" {
				c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcRelease", srcRel})
			}
			if srcEpoch != "" {
				c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcEpoch", srcEpoch})
			}
		}
		b.Components = append(b.Components, c)
	}
	appendLang(&b, lang)
	return json.Marshal(b)
}

// splitRelease splits "3.0.7-24.el9" at the last hyphen into version and release.
func splitRelease(vr string) (version, release string) {
	if i := strings.LastIndexByte(vr, '-'); i > 0 {
		return vr[:i], vr[i+1:]
	}
	return vr, ""
}

// rpmHeavySource reports whether an RPM package belongs to the kernel source
// (kernel, kernel-default, kernel-rt ...), which matches thousands of CVEs per
// binary package (see heavySource).
func rpmHeavySource(p inventory.Package) bool {
	n := p.SourceName
	if n == "" {
		n = p.Name
	}
	return n == "kernel" || strings.HasPrefix(n, "kernel-")
}

// rpmCanarySources are packages every supported RPM release has advisories for
// (see canarySources). SUSE advisories name the binary packages; glibc and bash
// exist everywhere.
var rpmCanarySources = []string{"glibc", "openssl", "bash", "curl"}
