package web

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

// validateText turns a runner.Validate error into a sentence for the user. The
// messages of the validator are fixed texts about the request itself; only the
// "semaphore: " prefix is dropped. A failed inventory lookup is an internal
// problem: it gets a generic sentence and stays in the log.
func validateText(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "inventory lookup") {
		return "the host could not be checked right now. Try again later."
	}
	return strings.TrimPrefix(msg, "semaphore: ")
}

// startErrText turns a failed task start into a sentence for the user and for
// the Detail column of the approval. Transport and Semaphore errors (URLs,
// addresses) stay in the log.
func startErrText(err error) string {
	switch {
	case errors.Is(err, rollout.ErrKillSwitch):
		return "The kill switch is active: no task is started."
	case errors.Is(err, rollout.ErrRateLimit):
		return "The hourly limit of tasks is reached. Try again later."
	case errors.Is(err, rollout.ErrDisabled):
		return "Starting tasks is disabled."
	}
	return "Semaphore did not accept the task. See the PatchSight log for the reason."
}

// invalidText is the text of a store.ErrInvalid error without its prefix.
func invalidText(err error) string {
	return strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")
}

// capFirst starts a store or validation message with a capital letter and ends
// it with a full stop, so it reads as a sentence in a dialog.
func capFirst(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return msg
	}
	r, n := utf8.DecodeRuneInString(msg)
	msg = string(unicode.ToUpper(r)) + msg[n:]
	if !strings.HasSuffix(msg, ".") && !strings.HasSuffix(msg, "?") && !strings.HasSuffix(msg, "!") {
		msg += "."
	}
	return msg
}

// paramsText shows the JSON object of an approval's parameters as sorted
// "key: value" pairs. Text that is not a JSON object stays as it is.
func paramsText(raw string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m == nil {
		return raw
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := ""
		if sv, ok := m[k].(string); ok {
			v = sv
		} else if jb, err := json.Marshal(m[k]); err == nil {
			v = string(jb)
		}
		parts = append(parts, k+": "+v)
	}
	return strings.Join(parts, ", ")
}
