package web

import "net/http"

// RouteWrap is nil in every normal build and then has no effect. A developer-only build
// sets it to wrap each registered route handler; pattern is "METHOD /path".
var RouteWrap func(pattern string, h http.Handler) http.Handler
