package web

import (
	"net/http"
	"strings"
)

// doneNotices are the fixed messages a page shows after a state-changing POST
// redirected to it with ?done=<key>. Only a key of this map is rendered; the
// query value is never echoed.
var doneNotices = map[string]string{
	"host-purged":        "The host and all its data were purged.",
	"host-parked":        "The host is parked.",
	"host-unparked":      "The host is not parked any more. The next inventory update reads it again.",
	"conf-saved":         "The confirmation was saved.",
	"conf-edited":        "The confirmation was changed.",
	"conf-removed":       "The confirmation was removed.",
	"fw-confirmed":       "The CPE of the component model was saved.",
	"fw-removed":         "The statement was removed.",
	"main-confirmed":     "The main software entry was saved.",
	"main-removed":       "The main software entry was removed.",
	"repo-confirmed":     "The repository was confirmed.",
	"repo-rejected":      "The repository was rejected.",
	"repo-removed":       "The repository mapping was removed.",
	"fact-saved":         "The fact was saved.",
	"fact-revoked":       "The fact was revoked.",
	"assess-saved":       "The assessment was saved.",
	"assess-bulk-saved":  "The assessment was saved for the selected targets.",
	"review-saved":       "The review of the CVE was saved. The review timer of the whole asset did not change.",
	"asset-review-saved": "The review of the whole asset was saved. The review timer starts again.",
	"approved-started":   "The approval was recorded and the task was started.",
	"approved-pending":   "The approval was recorded. The task start is still in progress: the status below updates when Semaphore answers.",
}

// doneKey is the ?done= key of a GET request ("" for any other method).
func doneKey(r *http.Request) string {
	if r.Method != http.MethodGet {
		return ""
	}
	return r.URL.Query().Get("done")
}

// doneURL adds ?done=<key> (or &done=) to a local redirect target, before any
// fragment.
func doneURL(target, key string) string {
	frag := ""
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target, frag = target[:i], target[i:]
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "done=" + key + frag
}
