package statusapi

import (
	"net/http"
	"time"
)

// Handler is HandlerTenants without a per-tenant endpoint (test helper).
func Handler(src Source, health Health, now func() time.Time) http.Handler {
	return HandlerTenants(src, health, now, nil)
}

// HandlerTenants is the handler without a snapshot: every request reads the source (tests).
func HandlerTenants(src Source, health Health, now func() time.Time, tenants []string) http.Handler {
	return newHandler(src, health, now, tenants, nil)
}
