package main

import (
	"strings"
	"testing"
)

// The sentinel page says what the box's LED shows, and the Switch stance
// page what a stance will make it do; a sentinel that hasn't reported yet
// says nothing.
func TestTheConsoleNamesTheLED(t *testing.T) {
	s := newServer(t, nil)
	owner := s.owner()
	site := s.createSite(owner, "Site A")
	hall := s.enrolSealed(owner, site, "a-hall")
	page := site + "/sentinels/" + hall.id

	if _, body := s.do("GET", page, nil, owner); strings.Contains(body, "Its LED") {
		t.Error("the page names an LED before the sentinel has reported")
	}
	if err := hall.report(); err != nil {
		t.Fatal(err)
	}
	if _, body := s.do("GET", page, nil, owner); !strings.Contains(body, "Its LED: steady green: passive, and reaching belfry") {
		t.Errorf("the sentinel page:\n%s", body)
	}
	if _, body := s.do("GET", page+"/connect", nil, owner); !strings.Contains(body, "its LED blinks amber") {
		t.Errorf("the Switch stance page doesn't say what the LED will do:\n%s", body)
	}
}
