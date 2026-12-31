package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// firmwareSpec is the sort whitelist of /firmware. Default: host, then component.
var firmwareSpec = listSpec{
	Path: "/firmware", DefSort: store.FirmwareSortHost, DefPer: 50,
	Cols: []listCol{
		{Key: store.FirmwareSortHost, Label: "Host"},
		{Key: store.FirmwareSortComponent, Label: "Component"},
		{Key: store.FirmwareSortVendor, Label: "Vendor"},
		{Key: store.FirmwareSortModel, Label: "Model"},
		{Key: store.FirmwareSortVersion, Label: "Version"},
		{Key: store.FirmwareSortDate, Label: "Date", DescFirst: true},
	},
}

// firmwareKindLabels are the names of the component kinds in the UI.
var firmwareKindLabels = map[string]string{
	inventory.FirmwareBIOS: "BIOS/UEFI", inventory.FirmwareBMC: "BMC", inventory.FirmwareNIC: "NIC",
	inventory.FirmwareDisk: "Disk", inventory.FirmwareFwupd: "fwupd device",
}

type firmwareKindOpt struct{ Value, Label string }

// firmwareRowView is one component row with the links of the page.
type firmwareRowView struct {
	store.FirmwareRow
	HostURL   string
	KindLabel string
	// Match is the CVE match of the component (host card, [firmware] match_cves on); nil = matching is off.
	Match *fwHostMatchView
}

// fwHostMatchView is the CVE match of one component on the host card.
type fwHostMatchView struct {
	store.FirmwareHostMatch
	CPE       string
	StatusTxt string
}

// firmwareChangeView is one history row: what happened to which component of which host.
type firmwareChangeView struct {
	store.FirmwareChange
	HostURL   string
	KindLabel string
	What      string // "updated", "first seen", "removed"
}

// firmwareView is the data of /firmware.
type firmwareView struct {
	Filter  store.FirmwareFilter
	Kinds   []firmwareKindOpt
	Rows    []firmwareRowView
	List    *ListView
	Cover   store.FirmwareCover
	Gaps    []store.FirmwareGapRow
	GapMore int
	Changes []firmwareChangeView
	Empty   bool // no host delivers firmware data yet
}

// hostFirmwareView is the Firmware card of the host page.
type hostFirmwareView struct {
	Host    store.FirmwareHost
	Rows    []firmwareRowView
	Changes []firmwareChangeView
	Match   bool   // [firmware] match_cves is on: the card shows the CVE match of each component
	Covered bool   // current data: the rows are the firmware of the host as of Host.Generated
	Virtual bool   // a virtual machine: reports no firmware, not flagged
	Reason  string // why the host is not covered
}

const (
	firmwareGapMax    = 200
	firmwareChangeMax = 25
)

func firmwareKindOpts() []firmwareKindOpt {
	o := make([]firmwareKindOpt, 0, len(inventory.FirmwareKinds))
	for _, k := range inventory.FirmwareKinds {
		o = append(o, firmwareKindOpt{k, firmwareKindLabels[k]})
	}
	return o
}

func firmwareRows(rows []store.FirmwareRow) []firmwareRowView {
	out := make([]firmwareRowView, len(rows))
	for i, r := range rows {
		out[i] = firmwareRowView{FirmwareRow: r, HostURL: "/hosts/" + url.PathEscape(r.Host), KindLabel: firmwareKindLabels[r.Kind]}
	}
	return out
}

func firmwareChangeRows(ch []store.FirmwareChange) []firmwareChangeView {
	out := make([]firmwareChangeView, len(ch))
	for i, c := range ch {
		what := "updated"
		switch {
		case c.OldVersion == "":
			what = "first seen"
		case c.NewVersion == "":
			what = "removed"
		}
		out[i] = firmwareChangeView{FirmwareChange: c, HostURL: "/hosts/" + url.PathEscape(c.Host), KindLabel: firmwareKindLabels[c.Kind], What: what}
	}
	return out
}

// firmwareText cuts a filter input to a length the page needs.
func firmwareText(q url.Values, key string) string {
	v := strings.TrimSpace(q.Get(key))
	if rs := []rune(v); len(rs) > 100 {
		v = string(rs[:100])
	}
	return v
}

// handleFirmware lists the firmware of the hosts in the user's scope, filtered and sorted on the server.
func (s *Server) handleFirmware(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	sc := s.scopeOf(sess.Identity).Store()
	f := store.FirmwareFilter{Host: firmwareText(q, "host"), Vendor: firmwareText(q, "vendor"), Model: firmwareText(q, "model"), Version: firmwareText(q, "version")}
	if _, ok := firmwareKindLabels[q.Get("kind")]; ok {
		f.Kind = q.Get("kind")
	}
	lp := parseList(q, firmwareSpec)
	ctx := r.Context()
	readPg := func() (store.CryptoRowsPage[store.FirmwareRow], error) {
		return s.store.ListFirmware(ctx, sc, f, store.FirmwareSort{Key: lp.Sort, Desc: lp.Desc}, store.CryptoPage{Limit: lp.Per, Offset: lp.Offset()})
	}
	pg, err := readPg()
	pg, err = lastPage(&lp, pg, err, len(pg.Rows), pg.Total, readPg)
	if err != nil {
		s.log.Error("firmware list", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	v := &firmwareView{Filter: f, Kinds: firmwareKindOpts(), Rows: firmwareRows(pg.Rows)}
	if v.Cover, err = s.store.FirmwareCoverage(ctx, sc); err != nil {
		s.log.Error("firmware coverage", "err", err)
	}
	gaps, err := s.store.FirmwareNotCovered(ctx, sc, firmwareGapMax+1)
	if err != nil {
		s.log.Error("firmware not covered", "err", err)
	}
	if len(gaps) > firmwareGapMax {
		gaps, v.GapMore = gaps[:firmwareGapMax], v.Cover.NotCovered-firmwareGapMax
	}
	v.Gaps = gaps
	// a host filter shows the changes of that host only (none when no host has that exact name);
	// without a filter, the newest changes of the fleet
	ch, err := s.store.FirmwareChanges(ctx, sc, f.Host, firmwareChangeMax)
	if err != nil {
		s.log.Error("firmware changes", "err", err)
	}
	v.Changes = firmwareChangeRows(ch)
	v.Empty = v.Cover.Reporting == 0 && v.Cover.Virtual == 0
	filters := url.Values{"host": {f.Host}, "kind": {f.Kind}, "vendor": {f.Vendor}, "model": {f.Model}, "version": {f.Version}}
	v.List = lp.view(filters, pg.Total)
	d := s.base(sess, "Firmware")
	d.Firmware = v
	s.render(w, http.StatusOK, "firmware", d)
}

// hostFirmware builds the Firmware card of the host page. nil = no host delivers firmware data (the
// feature is not in use), so the card would only be noise.
func (s *Server) hostFirmware(ctx context.Context, sc store.Scope, host string) *hostFirmwareView {
	if !s.firmware {
		return nil
	}
	use, err := s.store.FirmwareInUse(ctx, sc)
	if err != nil || !use {
		if err != nil {
			s.log.Error("host firmware", "err", err) // the page stays usable without the card
		}
		return nil
	}
	h, rows, ok, err := s.store.FirmwareHostDetail(ctx, sc, host)
	if err != nil {
		s.log.Error("host firmware", "err", err)
		return nil
	}
	v := &hostFirmwareView{Host: h}
	if !ok {
		v.Reason = "The host sends no firmware item (patchsight.firmware): link the template and install the scan timer."
		return v
	}
	switch h.Status {
	case store.FirmwareHostVirtual:
		v.Virtual = true
	case store.FirmwareHostOK:
		v.Covered = true
		v.Rows = firmwareRows(rows)
		if s.firmwareMatch {
			v.Match = true
			ms, err := s.store.FirmwareHostMatchesScoped(ctx, sc, host)
			if err != nil {
				s.log.Error("host firmware matches", "err", err)
			}
			for i := range v.Rows {
				m := ms[v.Rows[i].Kind+"\x00"+v.Rows[i].ID] // zero value: not matched (yet), so not covered
				v.Rows[i].Match = &fwHostMatchView{FirmwareHostMatch: m, CPE: fwCPE(m.Part, m.CPEVendor, m.CPEProduct),
					StatusTxt: fwStatusText(store.FirmwareModel{Status: m.Status, Origin: m.Origin})}
			}
		}
	default:
		v.Reason = h.Reason
	}
	ch, err := s.store.FirmwareChanges(ctx, sc, host, firmwareChangeMax)
	if err != nil {
		s.log.Error("host firmware changes", "err", err)
	}
	v.Changes = firmwareChangeRows(ch)
	return v
}
