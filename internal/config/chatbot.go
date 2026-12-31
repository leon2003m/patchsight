package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"patchsight/internal/chatbot"
	"patchsight/internal/notify"
)

// maxChatSenders bounds the allowlist.
const maxChatSenders = 100

// ChatUserIDRe is the accepted form of a Matrix user id.
var ChatUserIDRe = regexp.MustCompile(`^@[a-z0-9._=/+-]+:[A-Za-z0-9.\-]+(:\d+)?$`)

func (c *Config) validateChatbot() error {
	b := c.Chatbot
	if !b.Enabled {
		if len(b.AllowedSenders) > 0 || len(b.Rooms) > 0 || b.StateDir != "" {
			return errors.New("config: the chatbot settings need chatbot.enabled")
		}
		return nil
	}
	mx := c.Notify.Matrix
	if !c.Notify.Enabled || mx.Homeserver == "" || mx.RoomID == "" || mx.TokenFile == "" {
		return errors.New("config: chatbot.enabled needs notify.enabled and notify.matrix (homeserver, room_id, token_file)")
	}
	if len(b.AllowedSenders) == 0 {
		return errors.New("config: chatbot.allowed_senders must not be empty")
	}
	if len(b.AllowedSenders) > maxChatSenders {
		return fmt.Errorf("config: chatbot.allowed_senders has more than %d entries", maxChatSenders)
	}
	seen := map[string]bool{}
	for _, u := range b.AllowedSenders {
		if len(u) > 255 || !ChatUserIDRe.MatchString(u) {
			return errors.New("config: chatbot.allowed_senders: not a Matrix user id (@user:server)")
		}
		if seen[u] {
			return errors.New("config: chatbot.allowed_senders: an entry is listed twice")
		}
		seen[u] = true
	}
	if b.StateDir == "" || !filepath.IsAbs(b.StateDir) || strings.ContainsAny(b.StateDir, "\x00\r\n") {
		return errors.New("config: chatbot.state_dir must be an absolute path")
	}
	if len(b.ArticleDomains) > 100 {
		return errors.New("config: chatbot.article_domains has more than 100 entries")
	}
	if _, err := chatbot.ParseAllowlist(b.ArticleDomains); err != nil {
		return fmt.Errorf("config: chatbot.%w", err)
	}
	if len(b.RedirectDomains) > 100 {
		return errors.New("config: chatbot.redirect_domains has more than 100 entries")
	}
	if _, err := chatbot.ParseDomainList("redirect_domains", b.RedirectDomains); err != nil {
		return fmt.Errorf("config: chatbot.%w", err)
	}
	owners, _ := c.chatRoomMap()
	seen = map[string]bool{}
	for _, r := range b.Rooms {
		if !notify.ValidRoomID.MatchString(r) {
			return errors.New("config: chatbot.rooms: invalid room id")
		}
		if _, ok := owners[r]; !ok {
			return errors.New("config: chatbot.rooms: a room is not a Matrix room of [notify]")
		}
		if seen[r] {
			return errors.New("config: chatbot.rooms: a room is listed twice")
		}
		seen[r] = true
	}
	return nil
}

// ChatRoom is a room the bot answers in and whose data it may show: Tenant ""
// is the global room (all hosts), else only that tenant's hosts.
type ChatRoom struct {
	ID     string
	Tenant string
}

// chatRoomMap maps every Matrix notify room that the bot's account can read
// (the global room and the tenant targets on the same homeserver with the same
// token file) to its owners: "" for global, else a tenant id. skipped are tenant
// targets on another homeserver or with another token: one bot session cannot
// serve them.
func (c *Config) chatRoomMap() (owners map[string][]string, skipped []string) {
	n := c.Notify
	owners = map[string][]string{}
	add := func(room, owner string) {
		if !slices.Contains(owners[room], owner) {
			owners[room] = append(owners[room], owner)
		}
	}
	add(n.Matrix.RoomID, "")
	targets := map[string]NotifyTarget{}
	for _, t := range n.Targets {
		targets[t.Name] = t
	}
	for _, tn := range c.Tenants {
		for _, name := range tn.Notify {
			t, ok := targets[name]
			if !ok || t.Kind != "matrix" {
				continue
			}
			if t.Homeserver != n.Matrix.Homeserver || t.TokenFile != n.Matrix.TokenFile {
				skipped = append(skipped, name)
				continue
			}
			add(t.RoomID, tn.ID)
		}
	}
	return owners, skipped
}

// ChatRooms returns the rooms of the chat bot (the Rooms override, else every
// readable Matrix notify room). A room that belongs to the global scope and a
// tenant, or to two tenants, is not returned but listed in ambiguous (the bot
// stays silent there); skipped are tenant targets the bot cannot serve.
func (c *Config) ChatRooms() (rooms []ChatRoom, ambiguous, skipped []string) {
	owners, skipped := c.chatRoomMap()
	ids := c.Chatbot.Rooms
	if len(ids) == 0 {
		for id := range owners {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	for _, id := range ids {
		o := owners[id]
		if len(o) != 1 {
			ambiguous = append(ambiguous, id)
			continue
		}
		rooms = append(rooms, ChatRoom{ID: id, Tenant: o[0]})
	}
	return rooms, ambiguous, skipped
}
