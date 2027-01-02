// Package agentbundle holds the fingerprint of the agent bundle in lab/agent, the bundle this
// server was built with. A host reports its own fingerprint (patchsight.agent.bundle,
// lab/agent/pw-bundle.sh); another value, or none, means the host runs old or changed scripts.
package agentbundle

// Prefix starts every fingerprint (format version 1).
const Prefix = "pwb1:"

// Current reports whether a value that a host reported is the fingerprint of this server's bundle.
// An empty value (the item is missing: an old bundle) is never current.
func Current(reported string) bool { return reported != "" && reported == Expected }
