package store

import (
	"testing"

	"patchsight/internal/inventory"
)

func gapCtr(name string, dig int) inventory.Container {
	return inventory.Container{Name: name, ImageRef: "r/" + name + ":1", ImageDigest: imgDig(dig), State: "running"}
}

func (e *imgEnv) deployGap() int {
	return e.count(`SELECT COUNT(*) FROM (SELECT c.host, c.name, h.id AS hid FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
		WHERE c.image_digest <> '' GROUP BY c.host, c.name) g
		WHERE NOT EXISTS (SELECT 1 FROM container_deploy x JOIN hist_digests d ON d.id = x.digest_id
		  WHERE x.to_at IS NULL AND x.host_id = g.hid AND x.container = g.name
		    AND d.digest IN (SELECT k.image_digest FROM containers k WHERE k.host = g.host AND k.name = g.name AND k.image_digest <> ''))`)
}

func TestDeployGapScenarios(t *testing.T) {
	t.Parallel()
	const h = "host001.example.org"
	cases := []struct {
		name string
		run  func(e *imgEnv)
	}{
		{"same name twice in one scan", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 1), gapCtr("web-01", 0)))
			if n := e.count(`SELECT COUNT(*) FROM containers WHERE name = 'web-01'`); n != 2 {
				t.Fatalf("container rows = %d, want 2 (both digests stay for the image scan)", n)
			}
			if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 1 {
				t.Fatalf("open deployments = %d, want 1", n)
			}
			// steady scans in either order change nothing
			rows := e.imgHistRows()
			e.tick()
			e.snap(host(h, gapCtr("web-01", 0), gapCtr("web-01", 1)))
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1), gapCtr("web-01", 0)))
			if got := e.imgHistRows(); got != rows {
				t.Fatalf("history rows changed on steady scans: %d -> %d", rows, got)
			}
		}},
		{"unknown list with containers on a new host", func(e *imgEnv) {
			hs := host(h, gapCtr("web-01", 0))
			hs.ContainersKnown = false
			e.snap(hs)
			e.tick()
			e.snap(host(h, gapCtr("web-01", 0)))
		}},
		{"unknown list with changed containers, then known and same", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			hs := host(h, gapCtr("web-01", 1))
			hs.ContainersKnown = false
			e.snap(hs)
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1)))
		}},
		{"stale list then back with a new digest", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			hs := host(h)
			hs.ContainersKnown = false
			e.snap(hs)
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1)))
		}},
		{"host gone, swept, back with unknown list, then known", func(e *imgEnv) {
			e.s.SetHistory(HistoryOptions{Enabled: true, GoneGrace: 1})
			e.snap(host(h, gapCtr("web-01", 0)), host("host002.example.org"))
			e.tick()
			e.snap(host("host002.example.org"))
			e.tick()
			if _, err := e.s.HistorySweepGone(e.ctx); err != nil {
				t.Fatal(err)
			}
			e.tick()
			hs := host(h)
			hs.ContainersKnown = false
			e.snap(hs, host("host002.example.org"))
			e.tick()
			e.snap(host(h, gapCtr("web-01", 0)), host("host002.example.org"))
		}},
		{"host renamed and tenant moved", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			n := host("host009.example.org", gapCtr("web-01", 0))
			n.ZabbixID = "z" + h
			n.TenantID = "t1"
			e.snap(n)
		}},
		{"digest empty then back", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			c := gapCtr("web-01", 0)
			c.ImageDigest = ""
			e.snap(host(h, c))
			e.tick()
			e.snap(host(h, gapCtr("web-01", 2)))
		}},
		{"history off then on", func(e *imgEnv) {
			e.s.SetHistory(HistoryOptions{Enabled: false})
			e.snap(host(h, gapCtr("web-01", 0)))
			e.s.SetHistory(HistoryOptions{Enabled: true})
			e.tick()
			e.snap(host(h, gapCtr("web-01", 0)))
		}},
		{"history off for a change, then on", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.s.SetHistory(HistoryOptions{Enabled: false})
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1)))
			e.s.SetHistory(HistoryOptions{Enabled: true})
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1)))
		}},
		{"container order swapped", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0), gapCtr("web-02", 1)))
			e.tick()
			e.snap(host(h, gapCtr("web-02", 1), gapCtr("web-01", 0)))
		}},
		{"name reused by another zabbix host", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			n := host(h, gapCtr("web-01", 1))
			n.ZabbixID = "other"
			e.snap(n)
		}},
		{"stale flag with known list and carried containers", func(e *imgEnv) {
			e.snap(host(h, gapCtr("web-01", 0)))
			e.tick()
			hs := host(h)
			hs.Stale = []string{"docker.containers"}
			e.snap(hs)
			e.tick()
			e.snap(host(h, gapCtr("web-01", 1)))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newImgEnv(t, true)
			c.run(e)
			if n := e.deployGap(); n != 0 {
				t.Fatalf("%d containers without an open deployment of their digest", n)
			}
			e.verify(c.name)
		})
	}
}
