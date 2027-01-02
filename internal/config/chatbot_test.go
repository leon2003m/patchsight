package config

import (
	"strings"
	"testing"
)

const chatBase = `kill_switch_path = "/k"
public_url = "https://pw.example"
[notify]
enabled = true
[notify.matrix]
homeserver = "https://m.example"
room_id = "!g:m.example"
token_file = "/t"
[[tenant]]
id = "acme"
host_groups = ["Acme"]
notify = ["matrix:acme"]
[[notify.target]]
name = "matrix:acme"
kind = "matrix"
homeserver = "https://m.example"
room_id = "!acme:m.example"
token_file = "/t"
`

func TestChatbotConfigLoads(t *testing.T) {
	c, err := Load(write(t, chatBase+`
[chatbot]
enabled = true
allowed_senders = ["@owner:m.example", "@a.b-c_d=e/f+g:m.example:8448"]
state_dir = "/var/lib/chatbot"
article_domains = ["heise.de", "github.com/*/security/advisories"]
`))
	if err != nil {
		t.Fatal(err)
	}
	rooms, amb, skipped := c.ChatRooms()
	if len(rooms) != 2 || len(amb) != 0 || len(skipped) != 0 {
		t.Fatalf("%+v %v %v", rooms, amb, skipped)
	}
	got := map[string]string{}
	for _, r := range rooms {
		got[r.ID] = r.Tenant
	}
	if got["!g:m.example"] != "" || got["!acme:m.example"] != "acme" {
		t.Errorf("scopes: %v", got)
	}
	// the rooms override restricts to a subset
	c.Chatbot.Rooms = []string{"!acme:m.example"}
	if rooms, _, _ := c.ChatRooms(); len(rooms) != 1 || rooms[0].Tenant != "acme" {
		t.Errorf("override: %+v", rooms)
	}
}

func TestChatbotConfigRejects(t *testing.T) {
	good := "[chatbot]\nenabled = true\nallowed_senders = [\"@owner:m.example\"]\nstate_dir = \"/s\"\n"
	for name, body := range map[string]string{
		"no senders":        "[chatbot]\nenabled = true\nstate_dir = \"/s\"\n",
		"empty senders":     "[chatbot]\nenabled = true\nallowed_senders = []\nstate_dir = \"/s\"\n",
		"bad user id":       "[chatbot]\nenabled = true\nallowed_senders = [\"owner\"]\nstate_dir = \"/s\"\n",
		"upper-case local":  "[chatbot]\nenabled = true\nallowed_senders = [\"@Owner:m.example\"]\nstate_dir = \"/s\"\n",
		"space in user id":  "[chatbot]\nenabled = true\nallowed_senders = [\"@o wner:m.example\"]\nstate_dir = \"/s\"\n",
		"duplicate sender":  "[chatbot]\nenabled = true\nallowed_senders = [\"@o:m.example\", \"@o:m.example\"]\nstate_dir = \"/s\"\n",
		"no state dir":      "[chatbot]\nenabled = true\nallowed_senders = [\"@o:m.example\"]\n",
		"relative state":    "[chatbot]\nenabled = true\nallowed_senders = [\"@o:m.example\"]\nstate_dir = \"s\"\n",
		"unknown room":      good + "rooms = [\"!other:m.example\"]\n",
		"bad room":          good + "rooms = [\"#alias:m.example\"]\n",
		"bad domain":        good + "article_domains = [\"localhost\"]\n",
		"unicode domain":    good + "article_domains = [\"héise.de\"]\n",
		"unknown key":       good + "token = \"x\"\n",
		"disabled settings": "[chatbot]\nallowed_senders = [\"@o:m.example\"]\n",
	} {
		if _, err := Load(write(t, chatBase+body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// needs the Matrix notify section
	if _, err := Load(write(t, "kill_switch_path = \"/k\"\npublic_url = \"https://pw.example\"\n"+good)); err == nil {
		t.Error("chatbot without notify.matrix accepted")
	}
}

// The shipped example loads, keeps the bot off and carries the documented article list.
func TestExampleConfigChatbotDefaults(t *testing.T) {
	c, err := Load("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Chatbot.Enabled || len(c.Chatbot.ArticleDomains) < 20 {
		t.Fatalf("%+v", c.Chatbot)
	}
	for _, want := range []string{"heise.de", "github.com/advisories", "about.gitlab.com/releases", "security-tracker.debian.org"} {
		found := false
		for _, d := range c.Chatbot.ArticleDomains {
			found = found || d == want
		}
		if !found {
			t.Errorf("default list lacks %s", want)
		}
	}
}

func TestChatRoomsAmbiguousIsSilent(t *testing.T) {
	// a tenant target in the global room is a config error now; ChatRooms still
	// keeps such a room silent (defence in depth for a Config built in code)
	if _, err := Load(write(t, strings.Replace(chatBase, `room_id = "!acme:m.example"`, `room_id = "!g:m.example"`, 1)+
		"[chatbot]\nenabled = true\nallowed_senders = [\"@owner:m.example\"]\nstate_dir = \"/s\"\n")); err == nil ||
		!strings.Contains(err.Error(), "global [notify.matrix]") {
		t.Fatalf("tenant target in the global room: err = %v", err)
	}
	c, err := Load(write(t, chatBase+"[chatbot]\nenabled = true\nallowed_senders = [\"@owner:m.example\"]\nstate_dir = \"/s\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Notify.Targets {
		if c.Notify.Targets[i].RoomID == "!acme:m.example" {
			c.Notify.Targets[i].RoomID = "!g:m.example"
		}
	}
	// the global room is also a tenant room: ambiguous
	rooms, amb, _ := c.ChatRooms()
	if len(rooms) != 0 || len(amb) != 1 || amb[0] != "!g:m.example" {
		t.Fatalf("rooms %+v ambiguous %v", rooms, amb)
	}
	other := strings.Replace(chatBase+"[chatbot]\nenabled = true\nallowed_senders = [\"@owner:m.example\"]\nstate_dir = \"/s\"\n",
		"room_id = \"!acme:m.example\"\ntoken_file = \"/t\"", "room_id = \"!acme:m.example\"\ntoken_file = \"/other\"", 1)
	c, err = Load(write(t, other))
	if err != nil {
		t.Fatal(err)
	}
	rooms, _, skipped := c.ChatRooms()
	if len(rooms) != 1 || rooms[0].Tenant != "" || len(skipped) != 1 {
		t.Fatalf("rooms %+v skipped %v", rooms, skipped)
	}
}
