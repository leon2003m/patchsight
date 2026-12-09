package store

import (
	"context"
	"database/sql"
	"strings"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
)

// LimitLocalOSOnly is the limit of every image that is scanned from the package list of the host: the packages
// of the OS are matched, but nothing else in the image is (language packages, binaries that were
// copied into the image, other files). The image therefore never counts as fully covered, and its
// findings are shown.
const LimitLocalOSOnly = "local-os-packages-only"

// LocalImageTarget is a locally built image (a package list of local_image_pkgs that a container
// uses) with the state of its last scan. Ref is a scan reference of a container that uses it
// (images.LocalScanRef).
type LocalImageTarget = ImageTarget

// LocalImagePkgs is the stored package list of a locally built image.
type LocalImagePkgs struct {
	Digest, ImageID, Format string
	OS                      inventory.OS
	Rejected                int
	Packages                []inventory.Package
}

// saveLocalImagePkgs stores the package list of a container whose image is scanned from it. The key is the
// content key, so the same list is stored once and never changes.
func (s *Store) saveLocalImagePkgs(ctx context.Context, tx *sql.Tx, c inventory.Container) error {
	l := c.LocalImage
	if l == nil || c.ImageDigest == "" || !images.IsLocalScanRef(c.ScanRef) {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO local_image_pkgs(digest,image_id,format,os_id,os_version,pretty,rejected,pkgs,created_at) VALUES (?,?,?,?,?,?,?,?,?)`,
		c.ImageDigest, l.ImageID, l.Format, l.OS.ID, l.OS.Version, l.OS.Pretty, l.Rejected, strings.Join(l.PackageRows(), "\n"), s.ts())
	return err
}

// LocalImageQueue lists the locally built images that containers use, with the scan state of each.
func (s *Store) LocalImageQueue(ctx context.Context) ([]LocalImageTarget, error) {
	return queryAll(ctx, s.db, `
SELECT p.digest, (SELECT MIN(c.scan_ref) FROM containers c WHERE c.image_digest=p.digest AND c.scan_ref LIKE 'local-image/%'), s.digest IS NOT NULL, COALESCE(s.ok,0), COALESCE(s.db_version,''), COALESCE(s.scanned_at,''), CASE WHEN COALESCE(s.ok,0)=1 THEN '' ELSE COALESCE(s.error,'') END
FROM local_image_pkgs p LEFT JOIN image_scans s ON s.digest=p.digest
WHERE EXISTS(SELECT 1 FROM containers c WHERE c.image_digest=p.digest AND c.scan_ref LIKE 'local-image/%')
ORDER BY s.digest IS NOT NULL, COALESCE(s.scanned_at,''), p.digest`,
		scanImageTarget)
}

// LocalImagePackages reads the stored package list of a locally built image.
func (s *Store) LocalImagePackages(ctx context.Context, digest string) (LocalImagePkgs, error) {
	var l LocalImagePkgs
	var pkgs string
	err := s.db.QueryRowContext(ctx, `SELECT digest,image_id,format,os_id,os_version,pretty,rejected,pkgs FROM local_image_pkgs WHERE digest=?`, digest).
		Scan(&l.Digest, &l.ImageID, &l.Format, &l.OS.ID, &l.OS.Version, &l.OS.Pretty, &l.Rejected, &pkgs)
	if err != nil {
		return l, err
	}
	l.Packages = inventory.PackagesFromRows(pkgs)
	return l, nil
}

// NotFoundErrorPrefix starts the stored error of a registry scan whose digest the registry does not have
// (vuln.NotFoundPrefix has the same text; a test keeps both equal).
const NotFoundErrorPrefix = "digest not found at the registry (not scanned)"

// LimitRegistryFailedPrefix starts the limit of an image that is scanned from the package list because the scan from
// the registry failed for a reason other than "not found" (login, network, ...). A short cleaned text of the
// registry error follows. The registry error stays visible with the findings of the package list.
const LimitRegistryFailedPrefix = "registry-scan-failed:"

// RegistryScan is the stored state of the scan of a registry digest.
type RegistryScan struct {
	OK    bool
	Error string // error of the last failed attempt
}

// NotFound reports whether the scan failed because the registry (or Harbor) does not have the image.
func (r RegistryScan) NotFound() bool {
	return !r.OK && (strings.HasPrefix(r.Error, NotFoundErrorPrefix) || strings.HasPrefix(r.Error, NotInRegistryPrefix))
}

// RegistryScanStates reads the stored scan state of the digests. A digest that was never scanned has no entry.
func (s *Store) RegistryScanStates(ctx context.Context, digests []string) (map[string]RegistryScan, error) {
	type row struct {
		digest string
		RegistryScan
	}
	rows, err := queryAll(ctx, s.db, `SELECT digest, ok, CASE WHEN ok=1 THEN '' ELSE error END FROM image_scans WHERE digest IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, v *row) error {
			var ok int
			err := r.Scan(&v.digest, &ok, &v.Error)
			v.OK = ok == 1
			return err
		}, jsonNames(digests))
	m := make(map[string]RegistryScan, len(rows))
	for _, r := range rows {
		m[r.digest] = r.RegistryScan
	}
	return m, err
}

// LocalImageRegistryDigests lists the registry digests of the containers that run a package-list scanned image in
// place of the registry scan (at most 3).
func (s *Store) LocalImageRegistryDigests(ctx context.Context, digest string) ([]string, error) {
	return queryAll(ctx, s.db, `SELECT DISTINCT registry_digest FROM containers WHERE image_digest=?1 AND registry_digest<>'' ORDER BY registry_digest LIMIT 3`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, digest)
}
