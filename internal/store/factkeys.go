package store

import (
	"slices"
	"strings"
)

// KnownFact is a fact key that PatchSight knows by name. Values lists the
// allowed values; no Values means a free text value. Group is the heading of
// the fact form (Exposure, Access or Applications).
type KnownFact struct {
	Key    string
	Label  string
	Group  string
	Values []string
}

var boolValues = []string{"true", "false"}

// KnownFacts is the single list of fact keys that the fact form offers and that
// ValidateKnownFactValue checks. The assessment and precondition logic read
// facts by key and compare the value with the "safe" value of a precondition
// (see MatchPreconditions), so any key works there. The part of a key before
// the first dot names a product: the AI hint (factsMatchPackages) uses a fact
// only when that product is one of the packages of the finding. The "host."
// keys are about the whole host and the other keys name their product (gitlab,
// ssh). These are the keys an admin is likely to need. Every other key is a
// custom key. Stored keys never change their name.
var KnownFacts = []KnownFact{
	{Key: "host.internet_reachable", Group: "Exposure", Label: "Is this host reachable from the internet?", Values: boolValues},
	{Key: "host.web_ui_public", Group: "Exposure", Label: "Is the web interface open to the public?", Values: boolValues},
	{Key: "host.internal_only", Group: "Exposure", Label: "Is the host reachable only through VPN or the internal network?", Values: boolValues},
	{Key: "host.behind_proxy", Group: "Exposure", Label: "Is the host behind a reverse proxy or web application firewall?", Values: boolValues},
	{Key: "ssh.present", Group: "Access", Label: "Is an SSH server installed?", Values: boolValues},
	{Key: "ssh.password_login", Group: "Access", Label: "Does the SSH server allow password login?", Values: boolValues},
	{Key: "host.untrusted_local_users", Group: "Access", Label: "Can untrusted users log in to this host?", Values: boolValues},
	{Key: "gitlab.public_repos", Group: "Applications", Label: "Does GitLab have public repositories?", Values: boolValues},
	{Key: "gitlab.public_signup", Group: "Applications", Label: "Is GitLab sign-up open to anyone?", Values: boolValues},
}

// FactGroup is one heading of the fact form with its keys.
type FactGroup struct {
	Name  string
	Facts []KnownFact
}

// KnownFactGroups returns KnownFacts grouped by heading, in list order.
func KnownFactGroups() []FactGroup {
	var out []FactGroup
	for _, k := range KnownFacts {
		if n := len(out); n > 0 && out[n-1].Name == k.Group {
			out[n-1].Facts = append(out[n-1].Facts, k)
			continue
		}
		i := slices.IndexFunc(out, func(g FactGroup) bool { return g.Name == k.Group })
		if i >= 0 {
			out[i].Facts = append(out[i].Facts, k)
		} else {
			out = append(out, FactGroup{Name: k.Group, Facts: []KnownFact{k}})
		}
	}
	return out
}

// FactValue is one choice of the value select.
type FactValue struct{ Value, Label string }

// KnownFactValues is the choices of the value select: Yes and No for the
// stored values true and false.
func KnownFactValues() []FactValue {
	return []FactValue{{"true", "Yes"}, {"false", "No"}}
}

// AllowedValues is the allowed values joined by a space (a data attribute of
// the form). It is empty for a key with free text.
func (k KnownFact) AllowedValues() string { return strings.Join(k.Values, " ") }

// LookupKnownFact returns the known fact with that key.
func LookupKnownFact(key string) (KnownFact, bool) {
	for _, k := range KnownFacts {
		if k.Key == key {
			return k, true
		}
	}
	return KnownFact{}, false
}

// ValidateKnownFactValue checks value against the allowed values of a known
// key and returns the canonical value (lower case, as in the list). A custom
// key, or a known key without a fixed set of values, accepts any value.
func ValidateKnownFactValue(key, value string) (string, error) {
	k, ok := LookupKnownFact(key)
	if !ok || len(k.Values) == 0 {
		return value, nil
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if !slices.Contains(k.Values, v) {
		return "", invalid("the value of " + key + " must be one of: " + strings.Join(k.Values, ", "))
	}
	return v, nil
}
