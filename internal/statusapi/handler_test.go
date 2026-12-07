package statusapi

import (
	"net/http"
	"time"
)

// Handler is HandlerTenants without a per-tenant endpoint (test helper).
func Handler(src Source, health Health, now func() time.Time) http.Handler {
	return HandlerTenants(src, health, now, nil)
}
