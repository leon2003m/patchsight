// Command pw-fakezabbix is a fake Zabbix API for the limited-resource load test
// (scripts/perf-limited.sh, docs/SCALE.md). It serves host.get, item.get and
// history.get for the hosts of a scale database snapshot (the .snap.json file next to a
// pw-scalegen database), so the inventory refresh of PatchSight reads a real-looking
// fleet and really writes it. With -churn, some hosts change a package version at every
// host.get, so the refresh has changes to store, as on a fleet that gets updates every day.
// It is a developer tool, not part of the product.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// keys are the items every host reports; the item id is hostid*100+index+1.
var keys = []string{
	"system.sw.os.get", "patchsight.dpkg", "patchsight.apt.upgradable", "patchsight.reboot.required",
	"patchsight.virt.container", "patchsight.virt.machine", "patchsight.docker.containers",
	"patchsight.dpkg.origin", "patchsight.unmanaged.files", "patchsight.unmanaged.procs",
}

type server struct {
	hosts   []store.HostSnapshot
	churn   int           // hosts that change per host.get (0 = none)
	latency time.Duration // added to every request
	gen     atomic.Int64  // number of host.get calls so far
	reqs    atomic.Int64
}

func main() {
	snap := flag.String("snap", "", "snapshot JSON file written next to a pw-scalegen database (required)")
	listen := flag.String("listen", "127.0.0.1:18292", "address to listen on")
	churn := flag.Int("churn", 10, "hosts whose package list changes at every host.get")
	latency := flag.Duration("latency", 2*time.Millisecond, "delay added to every request")
	flag.Parse()
	if *snap == "" {
		log.Fatal("-snap is required")
	}
	raw, err := os.ReadFile(*snap)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{churn: *churn, latency: *latency}
	// Kept on purpose: store.HostSnapshot is in internal/store (out of scope for the tag pass);
	// the keys are the Go field names pw-scalegen wrote (musttag).
	if err := json.Unmarshal(raw, &s.hosts); err != nil { //nolint:musttag // see comment above
		log.Fatal(err)
	}
	log.Printf("fake zabbix: %d hosts on %s", len(s.hosts), *listen)
	mux := http.NewServeMux()
	mux.HandleFunc("/api_jsonrpc.php", s.rpc)
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

type request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	ID     int             `json:"id"`
}

func (s *server) rpc(w http.ResponseWriter, r *http.Request) {
	var req request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	time.Sleep(s.latency)
	var result any
	switch req.Method {
	case "host.get":
		g := s.gen.Add(1)
		log.Printf("host.get #%d (%d requests since the last one)", g, s.reqs.Swap(0))
		result = s.hostGet()
	case "item.get":
		s.reqs.Add(1)
		result = s.itemGet(req.Params)
	case "history.get":
		s.reqs.Add(1)
		result = s.historyGet(req.Params)
	default:
		http.Error(w, "method not allowed", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}); err != nil {
		log.Printf("fake zabbix: write answer: %v", err)
	}
}

func (s *server) hostGet() []map[string]any {
	out := make([]map[string]any, 0, len(s.hosts))
	for i, h := range s.hosts {
		ip := "10.20." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250+1)
		out = append(out, map[string]any{
			"hostid": h.ZabbixID, "host": h.Name,
			"hostgroups": []map[string]string{{"name": "Linux servers"}},
			"interfaces": []map[string]string{{"ip": ip, "useip": "1", "main": "1"}},
		})
	}
	return out
}

func (s *server) itemGet(params json.RawMessage) []map[string]string {
	var p struct {
		HostIDs []string `json:"hostids"`
		Filter  struct {
			Keys []string `json:"key_"`
		} `json:"filter"`
	}
	_ = json.Unmarshal(params, &p)
	want := map[string]bool{}
	for _, k := range p.Filter.Keys {
		want[k] = true
	}
	var out []map[string]string
	for _, hid := range p.HostIDs {
		n, err := strconv.Atoi(hid)
		if err != nil {
			continue
		}
		for i, k := range keys {
			if want[k] {
				out = append(out, map[string]string{"itemid": strconv.Itoa(n*100 + i + 1), "hostid": hid, "key_": k, "value_type": "4", "state": "0"})
			}
		}
	}
	return out
}

func (s *server) historyGet(params json.RawMessage) []map[string]string {
	var p struct {
		ItemIDs []string `json:"itemids"`
	}
	_ = json.Unmarshal(params, &p)
	if len(p.ItemIDs) != 1 {
		return nil
	}
	id, err := strconv.Atoi(p.ItemIDs[0])
	if err != nil || id < 1 {
		return nil
	}
	hostid, ki := strconv.Itoa((id-1)/100), (id-1)%100
	if ki >= len(keys) {
		return nil
	}
	for i := range s.hosts {
		if s.hosts[i].ZabbixID == hostid {
			return []map[string]string{{"value": s.value(i, keys[ki]), "clock": strconv.FormatInt(time.Now().Unix(), 10)}}
		}
	}
	return nil
}

// changed says whether host i changes in this generation.
func (s *server) changed(i int) bool {
	if s.churn <= 0 || len(s.hosts) == 0 {
		return false
	}
	g := int(s.gen.Load())
	return (i+g*s.churn)%len(s.hosts) < s.churn
}

func (s *server) value(i int, key string) string {
	h := s.hosts[i]
	var b strings.Builder
	switch key {
	case "system.sw.os.get":
		pretty := h.OS.Pretty
		if pretty == "" {
			pretty = "Debian GNU/Linux 12 (bookworm)"
		}
		return fmt.Sprintf(`{"os_type":"linux","product_name":%q}`, pretty)
	case "patchsight.dpkg":
		b.WriteString("#pw-v1 dpkg\n")
		suffix := ""
		if s.changed(i) {
			suffix = "+pw" + strconv.FormatInt(s.gen.Load(), 10)
		}
		for j, p := range h.Packages {
			v := p.Version
			if j == 0 {
				v += suffix
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", p.Name, v, p.Arch, p.SourceName, p.SourceVersion)
		}
	case "patchsight.apt.upgradable":
		b.WriteString("#pw-v1 apt-upgradable\n")
		for _, u := range h.Upgradable {
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", u.Name, u.Current, u.Candidate, u.OriginSuite)
		}
	case "patchsight.reboot.required":
		return "0"
	case "patchsight.virt.container", "patchsight.virt.machine":
		return "none"
	case "patchsight.docker.containers":
		b.WriteString("#pw-v1 docker\n")
		for _, c := range h.Containers {
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t\t\t%s\n", c.Name, c.ImageRef, c.ImageDigest, c.ComposeProject, c.State, c.ImageID)
		}
	case "patchsight.dpkg.origin":
		b.WriteString("#pw-v1 dpkg-origin\n@distro\tknown\n")
	case "patchsight.unmanaged.files":
		b.WriteString("#pw-v1 unmanaged-files\n")
	case "patchsight.unmanaged.procs":
		b.WriteString("#pw-v1 unmanaged-procs\n")
	}
	return wire(b.String())
}

// wire compresses a value that would pass the Zabbix text limit, like the agent does.
func wire(s string) string {
	if len(s) < inventory.TruncatedAtBytes-1024 {
		return s
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return inventory.GzipPrefix + base64.StdEncoding.EncodeToString(buf.Bytes())
}
