package llm

// Raise combines PatchSight's own attention decision with the AI hint. The AI
// can only raise attention, never lower it.
func Raise(own bool, s *Summary) bool { return own || (s != nil && s.NeedsAttention) }
