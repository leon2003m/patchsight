package collector

import (
	"context"
	"time"

	"patchsight/internal/images"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// readLocalImages reads the patchsight.docker.image.pkgs item of a host into res. Only a valid
// and current list is kept. An unsupported, missing, old, future-dated or invalid item leaves
// the host without a list: its locally built containers then stay "not scanned" (never clean).
func (c *Collector) readLocalImages(snap *store.HostSnapshot, it zabbix.Item, latest func(zabbix.Item) (string, time.Time, bool, error), res map[string]*inventory.LocalImages) error {
	if it.State == "1" {
		c.Log.Warn("image package list unsupported, locally built images are not scanned", "host", snap.Name, "key", it.Key)
		return nil
	}
	val, clock, ok, err := latest(it)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if age := c.clock().Sub(clock); clock.IsZero() || age > MaxItemAge || age < -futureTolerance {
		c.Log.Warn("image package list stale or without usable timestamp, locally built images are not scanned",
			"host", snap.Name, "key", it.Key, "clock", clock, "limit", MaxItemAge)
		return nil
	}
	l, err := inventory.ParseDockerImagePkgs(val)
	if err != nil {
		// Not an item error of the host: the host coverage does not depend on this optional list. Its
		// locally built containers stay "not scanned" (see linkLocalImages), which is counted in not_covered.
		if script, status, ok := inventory.AgentFailure(val); ok {
			c.Log.Warn("agent script failed on the host, locally built images are not scanned", "host", snap.Name, "key", it.Key, "script", script, "exit_status", status)
		} else {
			c.Log.Warn("image package list unreadable, locally built images are not scanned", "host", snap.Name, "key", it.Key, "bytes", len(val), "err", err)
		}
		return nil
	}
	if l.Duplicate > 0 {
		c.Log.Warn("image package list names an image twice, the first block is used", "host", snap.Name, "duplicates", l.Duplicate)
	}
	res[snap.Name] = &l
	return nil
}

// linkLocalImages decides, for every container of the host, whether its image is scanned from the package list
// of the host: the container is linked to the block of its image ID. It then gets the content key of the list
// as its digest, a scan reference that images.IsLocalScanRef knows, and the package list (stored once per key).
//
// A container without a registry digest (built on the host) uses the list whenever the block is usable.
//
// A container WITH a registry digest goes to the registry scan first, and a successful registry scan always wins.
// It falls back to the list (only when the block is usable) in these cases:
//   - the registry is not in the allowlist, or registry scanning is not configured (nothing can be scanned there);
//   - the stored registry scan says the registry does not have the image (Docker with the containerd image store gives
//     an image that was built on the host a digest that looks like the one of a pulled image);
//   - the stored registry scan failed for another reason (login, network). The error stays visible: the scan gets the
//     limit registry-scan-failed with the error text, and the registry scan is tried again and wins when it works.
//
// While the registry scan has no result yet, the container stays "pending" on the registry. For a fallback container
// the digest and the scan reference of the registry scan are kept (RegistryDigest, RegistryRef), so that scan goes on.
// Everything else stays "not scanned" with a fixed reason: no image ID (old agent), no item, no block for the image,
// or a block that cannot be used (unsupported OS, rpm database without rpm tool, cut off list).
func (c *Collector) linkLocalImages(ctx context.Context, s *store.HostSnapshot, list *inventory.LocalImages) {
	if list == nil {
		return // keeps the result of images.Classify (no registry digest)
	}
	var want []string
	for i := range s.Containers {
		ct := &s.Containers[i]
		if ct.ImageDigest != "" && ct.ScanRef != "" && ct.ImageID != "" && usable(list.Find(ct.ImageID)) {
			want = append(want, ct.ImageDigest)
		}
	}
	var states map[string]store.RegistryScan
	if len(want) > 0 && c.Store != nil {
		var err error
		if states, err = c.Store.RegistryScanStates(ctx, want); err != nil {
			c.Log.Error("read the registry scan state of images", "host", s.Name, "err", err)
			states = nil // without the state the registry scan stays in charge
		}
	}
	for i := range s.Containers {
		ct := &s.Containers[i]
		if ct.ImageID == "" {
			continue // an agent that does not send the image ID
		}
		blk := list.Find(ct.ImageID)
		if ct.ImageDigest != "" {
			if !usable(blk) {
				continue // the registry scan stays as it is; no fallback without a usable list
			}
			switch st, seen := states[ct.ImageDigest]; {
			case ct.ScanRef == "" && (ct.SkipReason == images.ReasonOff || ct.SkipReason == images.ReasonForeign):
				// nothing can be scanned at the registry: no registry scan to keep
			case ct.ScanRef != "" && seen && !st.OK:
				ct.RegistryDigest, ct.RegistryRef = ct.ImageDigest, ct.ScanRef
			default:
				continue // registry scan pending or successful, or the reference is not valid
			}
			c.useLocalImage(ct, blk)
			continue
		}
		if blk == nil {
			ct.ScanRef, ct.SkipReason = "", inventory.MissingLocalImageReason
			continue
		}
		if reason := blk.SkipReason(); reason != "" {
			ct.ScanRef, ct.SkipReason = "", reason
			continue
		}
		c.useLocalImage(ct, blk)
	}
}

// usable reports whether the block can be scanned.
func usable(b *inventory.LocalImage) bool { return b != nil && b.SkipReason() == "" }

// useLocalImage points the container at the package-list scan of its block.
func (c *Collector) useLocalImage(ct *inventory.Container, blk *inventory.LocalImage) {
	ct.ImageDigest = blk.Digest()
	ct.ScanRef, ct.SkipReason = images.LocalScanRef(ct.ImageRef, ct.ImageDigest), ""
	ct.LocalImage = blk
}
