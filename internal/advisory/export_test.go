package advisory

// The base URL of both clients is fixed in the product. The end-to-end test
// (package advisory_test, which also drives the web UI) points them at fake servers.
var (
	NewClientForTest    = newClient
	NewPackagistForTest = newPackagist
)
